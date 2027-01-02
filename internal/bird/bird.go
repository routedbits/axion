// Package bird talks to the BIRD routing daemon.
package bird

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/routedbits/axion/internal/engine"

	"github.com/routedbits/axion/internal/vrf"
)

// Daemon is a running BIRD.
type Daemon struct {
	Socket string
	// Config is the file BIRD was started with.
	Config string
	// StartTimeout is how long Configure waits for the daemon to come up.
	StartTimeout time.Duration
}

const (
	defaultTimeout = 30 * time.Second
	// Configuring has to wait while the daemon digests a full table.
	configureTimeout = 100 * time.Second
	// What a commit may have to wait for while a session is started again.
	exclusiveTimeout = 5 * time.Second
)

// line is one line of a reply. Codes 8000 and up are errors.
type line struct {
	code int
	text string
}

// command sends a command and passes the reply to f line by line. f may return
// false to stop early.
func (d Daemon) command(ctx context.Context, cmd string, f func(line) bool) error {
	if err := oneCommand(cmd); err != nil {
		return err
	}
	return d.session(ctx, func(ask asker) error { return ask(cmd, f) })
}

// oneCommand refuses what has several lines, as each of them would be a command.
func oneCommand(cmd string) error {
	if strings.ContainsFunc(cmd, unicode.IsControl) {
		return queryError("%q is not one command", cmd)
	}
	return nil
}

// asker sends a command over a connection that is open, see command. Nothing can follow a
// command whose reply was not read to its end.
type asker func(cmd string, f func(line) bool) error

// session opens a connection for several commands, which is faster than one for each.
func (d Daemon) session(ctx context.Context, f func(asker) error) error {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", d.Socket)
	if err != nil {
		return fmt.Errorf("routing daemon is not reachable: %w", err)
	}
	defer func() { _ = conn.Close() }()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(defaultTimeout)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	r := bufio.NewReader(conn)
	if err := readReply(r, func(line) bool { return true }); err != nil { // greeting
		return err
	}
	return f(func(cmd string, f func(line) bool) error {
		if err := oneCommand(cmd); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(conn, "%s\n", cmd); err != nil {
			return err
		}
		return readReply(r, f)
	})
}

// overflow is what BIRD writes instead of a line that is too long.
const overflow = "<line overflow>"

func readReply(r *bufio.Reader, f func(line) bool) error {
	code := 0
	for {
		s, err := r.ReadString('\n')
		if err != nil {
			return fmt.Errorf("routing daemon: %w", err)
		}
		s = strings.TrimSuffix(s, "\n")
		last := false
		switch {
		case strings.HasPrefix(s, "+"): // asynchronous message
			continue
		case strings.HasPrefix(s, " "):
			s = s[1:]
		case len(s) >= 5:
			if code, err = strconv.Atoi(s[:4]); err != nil {
				return fmt.Errorf("routing daemon: unexpected reply %q", s)
			}
			last, s = s[4] == ' ', s[5:]
		default:
			return fmt.Errorf("routing daemon: unexpected reply %q", s)
		}
		if code == 8000 && !last && s == overflow {
			code = 0 // only this line is lost, and others follow
		}
		if code >= 8000 {
			return &Error{code, s}
		}
		if !f(line{code, s}) || last {
			return nil
		}
	}
}

// Error is an error reported by BIRD.
type Error struct {
	Code int
	Text string
}

func (e *Error) Error() string { return "routing daemon: " + e.Text }

const (
	codeInProgress = 4 // BIRD still changes over to a configuration
	codeQueued     = 5 // and another one waits
	codeProtocol   = 1002
	codeNotFound   = 8001

	codeNotReloading = 8006 // the session is not up, or the neighbor cannot send its routes again
)

// alreadyDisabled is what BIRD says about what somebody has switched off, and what it has stopped itself.
const alreadyDisabled = "already disabled"

// Ping reports whether the daemon answers.
func (d Daemon) Ping(ctx context.Context) error {
	return d.command(ctx, "show status", func(line) bool { return true })
}

// Check does a dry run of a configuration.
func (d Daemon) Check(ctx context.Context, conf string) error {
	f, err := os.CreateTemp(filepath.Dir(d.Config), "check-*.conf")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.WriteString(conf)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	out, err := exec.CommandContext(ctx, "bird", "-p", "-c", f.Name()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("bird: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Configure makes the daemon use a configuration. Sessions whose settings did
// not change stay up. Only one call at a time, which the engine sees to.
func (d Daemon) Configure(ctx context.Context, conf string) error {
	// The directory has the group of the daemon and is setgid.
	if err := engine.WriteFileAtomic(d.Config, []byte(conf), 0o640); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, configureTimeout)
	defer cancel()
	for giveUp := time.Now().Add(d.StartTimeout); ; {
		err := d.session(ctx, func(ask asker) error {
			if err := settled(ctx, ask); err != nil {
				return err
			}
			// Only the change itself is exclusive: others must not wait while sessions end.
			return exclusive(ctx, func() error { return ask("configure", func(line) bool { return true }) })
		})
		var refused *Error
		if err == nil || errors.As(err, &refused) || time.Now().After(giveUp) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// settled waits until the daemon has finished with its last configuration. It answers
// "configure" before that: sessions that end take a while, above all with a full table.
// The next configuration waits here, not in BIRD.
func settled(ctx context.Context, ask asker) error {
	for {
		busy, err := reconfiguring(ask)
		if timedOut(err) {
			return stillBusy(err)
		}
		if err != nil || !busy {
			return err
		}
		select {
		case <-ctx.Done():
			return stillBusy(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func reconfiguring(ask asker) (busy bool, err error) {
	err = ask("configure status", func(l line) bool {
		busy = busy || l.code == codeInProgress || l.code == codeQueued
		return true
	})
	return busy, err
}

func stillBusy(err error) error {
	return fmt.Errorf("routing daemon is still busy with the previous configuration: %w", err)
}

func timedOut(err error) bool {
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded)
}

// changing is held by who changes what BIRD runs because of what it has just seen. Otherwise a commit in
// between could disable a session that is then started. It is a channel, as waiting for a mutex cannot end
// with a context. Nothing else is locked while it is held.
var changing = make(chan struct{}, 1)

func exclusive(ctx context.Context, f func() error) error {
	select {
	case changing <- struct{}{}:
	case <-ctx.Done():
		return stillBusy(ctx.Err())
	}
	defer func() { <-changing }()
	return f()
}

// Session is the state of a BGP session.
type Session struct {
	Instance    string `json:"instance,omitempty"`
	Neighbor    string `json:"neighbor"`
	PeerAS      uint32 `json:"peer_as"`
	LocalAS     uint32 `json:"local_as"`
	Description string `json:"description,omitempty"`
	State       string `json:"state"`
	// Disabled is set if somebody has switched the session off. It is also Down if BIRD has
	// stopped it itself, such as for too many routes, and then there is an error.
	Disabled  bool      `json:"disabled"`
	Since     string    `json:"since"` // RFC 3339
	LastError string    `json:"last_error,omitempty"`
	Families  []*Family `json:"families"`

	// Known while the session is established.
	PeerID            string        `json:"peer_id,omitempty"`
	LocalAddress      string        `json:"local_address,omitempty"`
	Kind              string        `json:"kind,omitempty"`       // such as "external multihop AS4"
	HoldTimer         string        `json:"hold_timer,omitempty"` // remaining/total seconds
	KeepaliveTimer    string        `json:"keepalive_timer,omitempty"`
	SendHoldTimer     string        `json:"send_hold_timer,omitempty"`
	Pending           string        `json:"pending,omitempty"` // not sent yet, such as "0 bytes"
	Capabilities      []*Capability `json:"peer_capabilities,omitempty"`
	LocalCapabilities []*Capability `json:"local_capabilities,omitempty"`

	// ConnectDelay is known while it waits to connect: remaining/total seconds.
	ConnectDelay string `json:"connect_delay,omitempty"`
	// Other is what BIRD says beyond that.
	Other []string `json:"other,omitempty"`

	protocol     string
	capabilities *[]*Capability // the list that is being read
}

// Capability is what a side of a session has announced.
type Capability struct {
	Name    string   `json:"name"`
	Details []string `json:"details,omitempty"`
}

// Limit is a maximum number of routes of a session.
type Limit struct {
	Name   string `json:"name"` // receive, import or export
	Routes uint64 `json:"routes"`
	Action string `json:"action,omitempty"`
	Hit    bool   `json:"hit"`
}

// Changes counts what happened to updates or withdraws.
type Changes struct {
	Name     string `json:"name"` // such as "import updates"
	Received uint64 `json:"received"`
	Rejected uint64 `json:"rejected"`
	Filtered uint64 `json:"filtered"`
	Ignored  uint64 `json:"ignored"`
	Limited  uint64 `json:"limited"`
	Accepted uint64 `json:"accepted"`
}

// Family is the state of an address family of a session.
type Family struct {
	Name     string `json:"name"` // inet or inet6
	Imported uint64 `json:"imported"`
	Filtered uint64 `json:"filtered"`
	// Kept is whether BIRD counts the routes in Filtered. It does with keep-received and for BMP.
	Kept     bool   `json:"-"`
	Exported uint64 `json:"exported"`
	Active   uint64 `json:"active"`

	State             string `json:"state,omitempty"`
	Limit             uint64 `json:"prefix_limit,omitempty"`
	UpdatesReceived   uint64 `json:"updates_received"`
	WithdrawsReceived uint64 `json:"withdraws_received"`
	UpdatesSent       uint64 `json:"updates_sent"`
	WithdrawsSent     uint64 `json:"withdraws_sent"`

	ImportState string     `json:"import_state,omitempty"`
	ExportState string     `json:"export_state,omitempty"`
	Preference  uint64     `json:"preference,omitempty"`
	NextHop     string     `json:"next_hop,omitempty"` // that is announced by default
	Pending     uint64     `json:"pending_prefixes"`
	Limits      []*Limit   `json:"limits,omitempty"`
	Changes     []*Changes `json:"changes,omitempty"`
}

var families = map[string]string{"ipv4": "inet", "ipv6": "inet6"}

// Sessions lists all BGP sessions.
func (d Daemon) Sessions(ctx context.Context) ([]*Session, error) {
	out := []*Session{}
	var cur *Session
	err := d.command(ctx, "show protocols all", func(l line) bool {
		switch l.code {
		case codeProtocol:
			cur = nil
			f := strings.Fields(l.text)
			if len(f) >= 5 && f[1] == "BGP" {
				cur = &Session{Since: f[4], Families: []*Family{}, protocol: f[0]}
				out = append(out, cur)
			}
		case 1006:
			if cur != nil {
				cur.detail(strings.TrimSpace(l.text))
			}
		}
		return true
	})
	for _, s := range out { // BIRD forgets errors when it is told to disable a session
		s.Disabled = s.State == "Down" && s.LastError == ""
	}
	return out, err
}

func (s *Session) detail(text string) {
	if name, ok := strings.CutPrefix(text, "Channel "); ok {
		s.Families = append(s.Families, &Family{Name: families[name]})
		return
	}
	key, val, isPair := strings.Cut(text, ":")
	val = strings.TrimSpace(val)
	switch text {
	case "Neighbor capabilities":
		s.capabilities = &s.Capabilities
		return
	case "Local capabilities":
		s.capabilities = &s.LocalCapabilities
		return
	}
	if key == "Session" {
		s.capabilities = nil
	}
	if l := s.capabilities; l != nil {
		switch {
		case !isPair:
			*l = append(*l, &Capability{Name: text})
		case key == "Hostname" || key == "Role": // they are not below another one
			*l = append(*l, &Capability{Name: key, Details: []string{val}})
		case len(*l) > 0 && val != "":
			c := (*l)[len(*l)-1]
			c.Details = append(c.Details, key+": "+val)
		}
		return
	}
	if len(s.Families) > 0 {
		s.Families[len(s.Families)-1].detail(key, val)
		return
	}
	number := func() uint32 { n, _ := strconv.ParseUint(val, 10, 32); return uint32(n) }
	switch key {
	case "VRF":
		s.Instance = vrf.FromDevice(val)
	case "Description":
		s.Description = val
	case "BGP state":
		s.State = val
	case "Neighbor address", "Neighbor range":
		s.Neighbor = val
	case "Neighbor AS":
		s.PeerAS = number()
	case "Local AS":
		s.LocalAS = number()
	case "Last error":
		s.LastError = val
	case "Neighbor ID":
		s.PeerID = val
	case "Source address":
		s.LocalAddress = val
	case "Session":
		s.Kind = val
	case "Hold timer":
		s.HoldTimer = val
	case "Keepalive timer":
		s.KeepaliveTimer = val
	case "Send hold timer":
		s.SendHoldTimer = val
	case "TX pending":
		s.Pending = val
	case "Connect delay":
		s.ConnectDelay = val
	case "Created", "":
	default:
		s.Other = append(s.Other, text)
	}
}

func (f *Family) detail(key, val string) {
	if strings.HasPrefix(key, "Pending ") { // "0 attribute sets with total 0 prefixes to send"
		_, n, _ := strings.Cut(key, " total ")
		_, _ = fmt.Sscan(n, &f.Pending)
		return
	}
	// Columns of statistics: received ... accepted
	column := func(i int) uint64 {
		c := strings.Fields(val)
		if len(c) == 0 {
			return 0
		}
		n, _ := strconv.ParseUint(c[(i+len(c))%len(c)], 10, 64)
		return n
	}
	if strings.HasSuffix(key, " updates") || strings.HasSuffix(key, " withdraws") {
		if len(strings.Fields(val)) == 7 {
			f.Changes = append(f.Changes, &Changes{Name: strings.ToLower(key), Received: column(0), Rejected: column(1), Filtered: column(2),
				Ignored: column(3), Limited: column(4) + column(5), Accepted: column(6)})
		}
	}
	switch key {
	case "State":
		f.State = val
	case "Import state":
		f.ImportState = val
	case "Export state":
		f.ExportState = val
	case "Preference":
		f.Preference = column(0)
	case "BGP Next hop":
		f.NextHop = val
	case "Receive limit", "Import limit", "Export limit":
		name, _, _ := strings.Cut(strings.ToLower(key), " ")
		f.Limits = append(f.Limits, &Limit{Name: name, Routes: column(0), Hit: strings.Contains(val, "HIT")})
		if name == "import" {
			f.Limit = column(0)
		}
	case "Action":
		if n := len(f.Limits); n > 0 {
			f.Limits[n-1].Action = val
		}
	case "Import updates":
		f.UpdatesReceived = column(0)
	case "Import withdraws":
		f.WithdrawsReceived = column(0)
	case "Export updates":
		f.UpdatesSent = column(-1)
	case "Export withdraws":
		f.WithdrawsSent = column(-1)
	case "Routes":
		for _, part := range strings.Split(val, ", ") {
			var n uint64
			var what string
			_, _ = fmt.Sscan(part, &n, &what) // unknown parts are ignored
			switch what {
			case "imported":
				f.Imported = n
			case "filtered":
				f.Filtered, f.Kept = n, true
			case "exported":
				f.Exported = n
			case "preferred":
				f.Active = n
			}
		}
	}
}

// Kinds of connections besides BGP.
const (
	RPKI = "rpki"
	BMP  = "bmp"
)

// Connection is a connection to a server that is not a neighbor.
type Connection struct {
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	Up    bool   `json:"up"`
	State string `json:"state"`
	Since string `json:"since"` // RFC 3339
	RPKI  *Cache `json:"rpki,omitempty"`
	// Pending is what waits for a BMP station, in bytes, rounded.
	Pending uint64 `json:"pending,omitempty"`

	protocol string
}

// Connections lists the connections to RPKI caches and BMP collectors.
func (d Daemon) Connections(ctx context.Context) ([]*Connection, error) {
	out := []*Connection{}
	var cur *Connection
	err := d.command(ctx, "show protocols all", func(l line) bool {
		text := strings.TrimSpace(l.text)
		if l.code == codeProtocol {
			cur = nil
			f := strings.Fields(text)
			if kind := strings.ToLower(append(f, "", "")[1]); len(f) >= 5 && (kind == RPKI || kind == BMP) {
				cur = &Connection{Kind: kind, State: strings.Join(append([]string{f[3]}, f[5:]...), " "), Since: f[4], Up: strings.EqualFold(strings.Join(f[5:], " "), "established"), protocol: f[0]}
				if kind == RPKI {
					cur.RPKI = &Cache{}
				}
				out = append(out, cur)
			}
			return true
		}
		key, val, _ := strings.Cut(text, ":")
		if key, val = strings.TrimSpace(key), strings.TrimSpace(val); cur != nil && key == "Description" {
			cur.Name = val
		} else if cur != nil && cur.RPKI != nil {
			cur.RPKI.parse(key, val)
		} else if cur != nil && key == "Pending TX" {
			cur.Pending = size(val)
		}
		return true
	})
	return out, err
}

// size reads an amount of data such as "12.5 kB (limit 1024 MB)".
func size(s string) uint64 {
	s, _, _ = strings.Cut(s, "B")
	s = strings.TrimSpace(s)
	shift := 0
	if n := len(s); n > 0 {
		if i := strings.IndexByte("kMGTPE", s[n-1]); i >= 0 {
			s, shift = strings.TrimSpace(s[:n-1]), 10*(i+1)
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f < 0 {
		return 0
	}
	return uint64(math.Ldexp(f, shift))
}

// EmptyTable is for protocols that need a table and no routes. Nobody else sees it.
const EmptyTable = "ra_none"

// Advertisement is the state of router advertisements on an interface.
type Advertisement struct {
	Interface string `json:"interface"`
	// Lifetime is how long hosts use this router as their default, in seconds.
	Lifetime int    `json:"lifetime"`
	Sent     string `json:"sent,omitempty"` // the last one, RFC 3339
	// Next is when the next one is due, in seconds.
	Next float64 `json:"next"`
}

// Advertisements lists the interfaces where hosts are told about this router. Those
// that are disabled are missing.
func (d Daemon) Advertisements(ctx context.Context) ([]Advertisement, error) {
	out := []Advertisement{}
	err := d.command(ctx, "show radv interfaces", func(l line) bool {
		f := strings.Fields(l.text)
		if len(f) != 4 {
			return true // a heading
		}
		lifetime, err := strconv.Atoi(f[1])
		if err != nil {
			return true
		}
		a := Advertisement{Interface: f[0], Lifetime: lifetime}
		if _, err := time.Parse(time.RFC3339, f[2]); err == nil {
			a.Sent = f[2]
		}
		a.Next, _ = strconv.ParseFloat(f[3], 64)
		out = append(out, a)
		return true
	})
	var none *Error
	if errors.As(err, &none) && strings.HasPrefix(none.Text, "There is no RAdv") {
		err = nil
	}
	return out, err
}

// Of tells whether a session is the one with a neighbor, or one of a range if neighbor is a
// prefix. Without a neighbor, it is any session of the router.
func (s *Session) Of(instance, neighbor string) bool {
	if neighbor == "" {
		return true
	}
	if p, err := netip.ParsePrefix(neighbor); err == nil {
		name := RangeName(instance, p)
		return s.protocol == name || strings.HasPrefix(s.protocol, name+"_")
	}
	a, err := netip.ParseAddr(neighbor)
	return err == nil && s.Instance == instance && SameNeighbor(s.Neighbor, a)
}

// Up tells whether the session exchanges routes.
func (s *Session) Up() bool { return s.State == "Established" }

// Resends tells whether the neighbor can send its routes again without a new session.
func (s *Session) Resends() bool {
	return slices.ContainsFunc(s.Capabilities, func(c *Capability) bool { return c.Name == "Route refresh" })
}

// routeType names the type of a route like the configuration does.
func routeType(s string) string {
	if s == "blackhole" {
		return "discard"
	}
	return s
}

// shutdownText has no character that ends a string of BIRD, and a length that all neighbors
// accept (RFC 9003).
var shutdownText = regexp.MustCompile(`^[ !#-~]{0,128}$`)

// CheckShutdownText tells what is wrong with a text for neighbors.
func CheckShutdownText(s string) error {
	if !shutdownText.MatchString(s) {
		return queryError("the text must have up to 128 ASCII characters, without quotation marks")
	}
	return nil
}

// Shutdown ends the sessions for which which is true, and tells the neighbors a text. They start again with
// a configuration that does not disable them.
func (d Daemon) Shutdown(ctx context.Context, which func(*Session) bool, text string) error {
	if err := CheckShutdownText(text); err != nil {
		return err
	}
	l, err := d.Sessions(ctx)
	for _, s := range l {
		if s.Up() && which(s) {
			err = errors.Join(err, d.command(ctx, "disable "+s.protocol+` "`+text+`"`, func(line) bool { return true }))
		}
	}
	return err
}

// Clear restarts the session with a neighbor, also one that BIRD has stopped because of an error, such
// as too many routes. If soft is set, both sides only send their routes again and the session stays up.
func (d Daemon) Clear(ctx context.Context, instance, neighbor string, soft bool) error {
	a, err := parseNeighbor(neighbor)
	if err := errors.Join(err, checkInstance(instance)); err != nil {
		return err
	}
	err = d.clear(ctx, ProtocolName(instance, a), soft)
	var unknown *Error
	if errors.As(err, &unknown) {
		name, err := d.find(ctx, instance, a)
		if err != nil {
			return err
		}
		return d.clear(ctx, name, soft)
	}
	return err
}

func (d Daemon) clear(ctx context.Context, name string, soft bool) error {
	cmd := "restart "
	if soft {
		cmd = "reload bgp "
	}
	var refused []string
	err := d.command(ctx, cmd+name, func(l line) bool {
		if strings.Contains(l.text, ": not ") || strings.Contains(l.text, "is not") || strings.Contains(l.text, alreadyDisabled) {
			_, why, _ := strings.Cut(l.text, ": ")
			refused = append(refused, why)
		}
		return true
	})
	var failed *Error
	if errors.As(err, &failed) && failed.Code == codeNotReloading {
		_, why, _ := strings.Cut(failed.Text, ": ")
		refused, err = []string{why}, nil
	}
	if err != nil || len(refused) == 0 {
		return err
	}
	return d.startAgain(ctx, name, refused)
}

// startAgain starts a session that BIRD has stopped itself, or tells why refused was the answer.
func (d Daemon) startAgain(ctx context.Context, name string, refused []string) error {
	ctx, cancel := context.WithTimeout(ctx, defaultTimeout)
	defer cancel()
	for {
		// Until a commit is finished, BIRD shows sessions as they were before.
		if err := d.session(ctx, func(ask asker) error { return settled(ctx, ask) }); err != nil {
			return err
		}
		again := false
		err := exclusive(ctx, func() (err error) {
			// Commits wait for this, also those that protect the memory.
			ctx, cancel := context.WithTimeout(ctx, exclusiveTimeout)
			defer cancel()
			err = d.session(ctx, func(ask asker) (err error) { again, err = reconfiguring(ask); return err })
			if err == nil && !again {
				err = d.startStopped(ctx, name, refused)
			}
			if timedOut(err) {
				err = fmt.Errorf("routing daemon does not answer: %w", err)
			}
			return err
		})
		if err != nil || !again {
			return err
		}
	}
}

func (d Daemon) startStopped(ctx context.Context, name string, refused []string) error {
	l, err := d.Sessions(ctx)
	if err != nil {
		return err
	}
	stopped := slices.Contains(refused, alreadyDisabled)
	if i := slices.IndexFunc(l, func(s *Session) bool { return s.protocol == name }); i >= 0 {
		switch s := l[i]; {
		case s.Disabled || stopped && s.LastError == "": // the latter while it is still closing
			return queryError("the session is disabled in the configuration, for maintenance, or because of insufficient memory")
		case stopped:
			// BIRD restarts only what runs. If the reason still exists, it stops the session again.
			return d.command(ctx, "enable "+name, func(line) bool { return true })
		case s.State == "Down":
			return queryError("the session is down: %s", s.LastError)
		}
	}
	return queryError("%s", strings.Join(refused, ", "))
}

// Table is the size of a routing table.
type Table struct {
	Instance string `json:"instance,omitempty"`
	Family   string `json:"family"`   // inet, inet6, or rpki4 and rpki6
	Networks uint64 `json:"networks"` // with a best route
	Routes   uint64 `json:"routes"`
	// Installed is the number of routes given to the kernel.
	Installed uint64 `json:"installed"`
}

// Summary describes the routing tables as a whole.
type Summary struct {
	Tables []*Table `json:"tables"`
	// Memory is what BIRD has allocated, in bytes.
	Memory uint64 `json:"memory_bytes"`
}

var (
	memoryLine = regexp.MustCompile(`^Total:\s+([\d.]+)\s+(\w+)\s+([\d.]+)\s+(\w+)$`)
	units      = map[string]float64{"B": 1, "kB": 1 << 10, "MB": 1 << 20, "GB": 1 << 30}
)

// Summary adds up the counters of all protocols. Counting the routes would
// have BIRD walk through the whole table, which may be compressed or cold.
func (d Daemon) Summary(ctx context.Context) (Summary, error) {
	s := Summary{Tables: []*Table{}}
	table := func(name string) *Table {
		instance, family := instanceOf(name)
		for _, t := range s.Tables {
			if t.Instance == instance && t.Family == family {
				return t
			}
		}
		t := &Table{Instance: instance, Family: family}
		s.Tables = append(s.Tables, t)
		return t
	}
	kernel, name := false, ""
	err := d.command(ctx, "show protocols all", func(l line) bool {
		text := strings.TrimSpace(l.text)
		if l.code == codeProtocol {
			f := strings.Fields(text)
			kernel, name = len(f) > 1 && f[1] == "Kernel", ""
			return true
		}
		key, val, _ := strings.Cut(text, ":")
		if key == "Table" {
			name = strings.TrimSpace(val)
		}
		if key != "Routes" || name == "" || name == EmptyTable {
			return true
		}
		t := table(name)
		for _, part := range strings.Split(val, ",") {
			f := strings.Fields(part)
			if len(f) != 2 {
				continue
			}
			n, _ := strconv.ParseUint(f[0], 10, 64)
			switch {
			case f[1] == "imported":
				t.Routes += n
			case f[1] == "preferred":
				t.Networks += n
			case f[1] == "exported" && kernel:
				t.Installed += n
			}
		}
		return true
	})
	return s, errors.Join(err, d.command(ctx, "show memory", func(l line) bool {
		if m := memoryLine.FindStringSubmatch(strings.TrimSpace(l.text)); m != nil {
			effective, _ := strconv.ParseFloat(m[1], 64)
			overhead, _ := strconv.ParseFloat(m[3], 64)
			s.Memory = uint64(effective*units[m[2]] + overhead*units[m[4]])
		}
		return true
	}))
}

// ErrQuery is returned for queries that make no sense.
var ErrQuery = errors.New("invalid query")

// ErrNotKept is returned for received routes that BIRD does not remember.
var ErrNotKept = fmt.Errorf("%w: what this neighbor sent is only remembered with keep-received", ErrQuery)

// Route is one path to a destination.
type Route struct {
	Prefix      string   `json:"prefix"`
	Active      bool     `json:"active"`
	Type        string   `json:"type"`     // unicast, discard, unreachable
	Protocol    string   `json:"protocol"` // BGP, static, device
	Preference  int      `json:"preference"`
	NextHops    []string `json:"next_hops"`
	From        string   `json:"from,omitempty"`
	Age         string   `json:"since"`
	ASPath      string   `json:"as_path,omitempty"` // ends in Cut if it is too long
	Origin      string   `json:"origin,omitempty"`
	LocalPref   string   `json:"local_preference,omitempty"`
	MED         string   `json:"metric,omitempty"`
	Communities string   `json:"communities,omitempty"`

	ExtendedCommunities string `json:"extended_communities,omitempty"`
	BGPNextHop          string `json:"bgp_next_hop,omitempty"` // as the neighbor sent it
	ResolvedVia         string `json:"resolved_via,omitempty"`
	IGPMetric           string `json:"igp_metric,omitempty"` // to the BGP next hop
	OriginatorID        string `json:"originator_id,omitempty"`
	ClusterList         string `json:"cluster_list,omitempty"`
	Aggregator          string `json:"aggregator,omitempty"`
	AtomicAggregate     bool   `json:"atomic_aggregate,omitempty"`
	OnlyToCustomer      string `json:"only_to_customer,omitempty"` // RFC 9234
	AIGP                string `json:"aigp,omitempty"`
	// Other are attributes without a field above, as BIRD writes them.
	Other []string `json:"other,omitempty"`

	// RPKI is the result of origin validation: valid, invalid or unknown. Only known for
	// routes from BGP, and with RPKI servers.
	RPKI string `json:"rpki,omitempty"`
	// InactiveReason is one of the constants ByPreference and so on. Only known if all routes to
	// the prefix were looked at.
	InactiveReason string `json:"inactive_reason,omitempty"`

	session string // protocol that it is from
	stale   bool   // kept by long-lived graceful restart
	metric  string // to the next hop, with the accumulated one
	origin  string // last AS of the path, 0 if it is empty or ends in a set
}

// Families of routes, in the words of the configuration.
const (
	Inet  = "inet"
	Inet6 = "inet6"
)

// RouteQuery selects routes.
type RouteQuery struct {
	// For limits the result to one prefix, or the best match of an address.
	For string
	// Neighbor limits the result to routes received from a BGP neighbor.
	Neighbor string
	// Instance is the routing instance, empty for the default one.
	Instance string
	// Family is Inet, Inet6 or empty for both.
	Family string
	// Table is a table other than those of the instance.
	Table string
	// View is empty for the routes that take part in the selection, or one of
	// the constants below.
	View string
	// Active limits the result to routes that are used, the best of each prefix.
	Active bool
	// Limit is the maximum number of paths returned, if a single prefix does not
	// have more.
	Limit int
	// After is the last prefix of the page before.
	After string
	// OrLonger adds the routes inside of the prefix in For.
	OrLonger bool
	// Count asks for the number of routes only.
	Count bool
	// Brief leaves out Route.RPKI and Route.InactiveReason, which take further questions.
	Brief bool

	// Protocol is BGP or empty for all.
	Protocol string
	// Filters for routes from BGP, which they imply. All of them have to match.
	OriginAS, NeighborAS, ThroughAS string // last, first and any AS in the path
	ASPath                          string // regular expression, see pathMasks
	PathLength                      string // N or N-M
	Community                       string // as in the configuration
	RPKI                            string // valid, invalid or unknown

	session string // protocol of Neighbor in BIRD, if known
}

// Views of the routes.
const (
	// Filtered are routes that an import policy has rejected. BIRD only knows
	// them if it is configured to keep them.
	Filtered = "filtered"
	// Advertised are the routes that are sent to the neighbor.
	Advertised = "advertised"
	// Received are the routes as the neighbor sent them, before any policy. BIRD
	// only knows them if it is configured to keep those that are rejected.
	Received = "received"
)

// pathLine is the first line of a route, such as
//
//	10.0.0.0/8  unicast [bgp_a 2027-01-01T10:00:00Z from 192.0.2.1] * (100s/20) [AS65002i]
//
// BIRD cuts long attributes in the lines below, but not what is in this one.
var pathLine = regexp.MustCompile(`^(\S*)\s+(\S+) \[(\S+) (\S+)(?: from ([^\]]+))?\]( \*)?.*?\((\d+)-?(s?)(?:/(\d+|[-?]))?\)(?: \[(?:AS(\d+))?)?`)

func queryError(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrQuery}, args...)...)
}

// Routes lists routes, ordered by prefix.
func (d Daemon) Routes(ctx context.Context, q RouteQuery) (Page, error) {
	if err := checkInstance(q.Instance); err != nil {
		return Page{}, err
	}
	which := "" // a single destination
	families := []bool{true, false}
	if q.For != "" {
		addr, errA := netip.ParseAddr(q.For)
		prefix, errP := netip.ParsePrefix(q.For)
		switch {
		case q.OrLonger && errP != nil:
			return Page{}, queryError("orlonger needs a prefix")
		case q.After != "" && !q.OrLonger:
			return Page{}, queryError("the routes to one destination have no further pages")
		case errA == nil && addr.Zone() == "":
			which, families = "for "+addr.String(), []bool{addr.Is4()}
		case errP == nil:
			which, families = prefix.Masked().String(), []bool{prefix.Addr().Is4()}
		default:
			return Page{}, queryError("%q is not an address or prefix", q.For)
		}
	}
	if q.For == "" && q.OrLonger {
		return Page{}, queryError("orlonger needs a prefix")
	}
	switch q.Family {
	case "":
	case Inet, Inet6:
		v4 := q.Family == Inet
		if !slices.Contains(families, v4) {
			return Page{}, queryError("%s is not in family %s", q.For, q.Family)
		}
		families = []bool{v4}
	default:
		return Page{}, queryError("unknown family %q", q.Family)
	}
	options, protocol := "", "" // the order of the options does not matter to BIRD
	switch q.View {
	case "":
	case Filtered:
		options = " filtered"
	case Advertised, Received:
		if q.Neighbor == "" {
			return Page{}, queryError("a neighbor is needed")
		}
	default:
		return Page{}, queryError("unknown view %q", q.View)
	}
	if q.Active {
		if q.View != "" {
			return Page{}, queryError("only routes that take part in the selection can be active")
		}
		options += " primary"
	}
	if q.Neighbor != "" {
		a, err := parseNeighbor(q.Neighbor)
		if err != nil {
			return Page{}, err
		}
		protocol = cmp.Or(q.session, ProtocolName(q.Instance, a))
		switch q.View {
		case Received: // has a table of its own
		case Advertised:
			options += " export " + protocol
		default:
			options += " protocol " + protocol
		}
	}
	filter, err := q.where(families[0])
	if err != nil {
		return Page{}, err
	}
	if q.RPKI != "" {
		if err := d.validates(ctx); err != nil {
			return Page{}, err
		}
	}
	var page Page
	if which == "" || q.OrLonger {
		page, err = d.pages(ctx, q, protocol, families, options)
	} else {
		ask := func() {
			page.Routes, err = d.read(ctx, "show route "+which+" all"+options+d.source(q, protocol, families[0])+where(filter))
			err = missing(q, err)
		}
		ask()
		if addr, e := netip.ParseAddr(q.For); e == nil && err == nil && len(page.Routes) == 0 && (q.View == "" || q.View == Advertised) {
			var ok bool
			if which, ok, err = d.behindFiltered(ctx, q, addr); ok && err == nil {
				ask()
			}
		}
		page.Total = len(page.Routes)
		if q.Count {
			page.Routes = []*Route{}
		} else if q.Limit > 0 && page.Total > q.Limit {
			page.Routes, page.Truncated = page.Routes[:q.Limit], true
		}
	}
	var refused *Error
	if errors.As(err, &refused) && q.Neighbor != "" && q.session == "" {
		// No instance has its name; it may be one that connected to a range.
		if a, _ := parseNeighbor(q.Neighbor); a.IsValid() {
			if q.session, err = d.find(ctx, q.Instance, a); err != nil {
				return Page{}, err
			}
			return d.Routes(ctx, q)
		}
	}
	if err != nil {
		return Page{}, err
	}
	if !q.Brief { // what fails here is missing, but the routes are known
		d.validate(ctx, q.RPKI, page.Routes)
		if q.View == "" && !q.Active && q.Neighbor == "" && !q.Filters() {
			d.explain(ctx, page.Routes)
		}
	}
	if q.View == Received {
		for _, r := range page.Routes {
			// The next hop has not been looked up yet.
			if r.Type == "recursive" {
				r.Type, r.NextHops = "unicast", []string{r.BGPNextHop}
			}
		}
	}
	return page, nil
}

// read runs a command that lists few routes.
func (d Daemon) read(ctx context.Context, cmd string) ([]*Route, error) {
	routes, prefix := []*Route{}, ""
	var attribute []string // the lines of the last one
	flush := func() {
		if len(attribute) > 0 && len(routes) > 0 {
			routes[len(routes)-1].detail(strings.Join(attribute, " "))
		}
		attribute = attribute[:0]
	}
	err := d.command(ctx, cmd, func(l line) bool {
		switch {
		case l.text == overflow:
			// Which one is not known, except for the path, which is always behind the origin.
			path := len(attribute) == 1 && strings.HasPrefix(attribute[0], "bgp_origin:")
			flush()
			if len(routes) > 0 && path {
				routes[len(routes)-1].ASPath = Cut
			}
		case !strings.HasPrefix(l.text, "\t"):
			flush()
			m := pathLine.FindStringSubmatch(l.text)
			if m == nil {
				return true // table header, end of reply
			}
			if m[1] != "" {
				prefix = m[1]
			}
			pref, _ := strconv.Atoi(m[7])
			routes = append(routes, &Route{
				Prefix: prefix, Type: routeType(m[2]), Age: m[4], From: m[5], Active: m[6] != "", Preference: pref, NextHops: []string{},
				session: m[3], stale: m[8] != "", metric: m[9], origin: cmp.Or(m[10], "0"),
			})
		default:
			if !strings.HasPrefix(l.text, "\t\t") { // else it is the rest of a long list
				flush()
			}
			attribute = append(attribute, strings.TrimSpace(l.text))
		}
		return true
	})
	flush()
	return routes, found(err)
}

// Cut is the end of an attribute that is too long for BIRD to write, or all there is of it.
const Cut = "..."

// communities turns "(65001,1,2)" of BIRD into 65001:1:2.
var communities = strings.NewReplacer(", ", ":", ",", ":", "(", "", ")", "")

func (r *Route) detail(text string) {
	if hop, ok := strings.CutPrefix(text, "via "); ok {
		r.NextHops = append(r.NextHops, hop)
		return
	}
	if strings.HasPrefix(text, "dev ") {
		r.NextHops = append(r.NextHops, text)
		return
	}
	key, val, _ := strings.Cut(text, ":")
	val = strings.TrimSpace(val)
	switch key {
	case "source":
		r.Protocol = val
	case "bgp_path":
		r.ASPath = val
	case "bgp_origin":
		r.Origin = val
	case "bgp_local_pref":
		r.LocalPref = val
	case "bgp_med":
		r.MED = val
	case "bgp_community", "bgp_large_community":
		r.Communities = strings.TrimSpace(r.Communities + " " + communities.Replace(val))
	case "bgp_ext_community":
		r.ExtendedCommunities = communities.Replace(val)
	case "bgp_next_hop":
		r.BGPNextHop = val
	case "hostentry":
		val, _, _ = strings.Cut(strings.TrimPrefix(val, "via "), " table ")
		r.ResolvedVia = val
	case "igp_metric", "local_metric":
		r.IGPMetric = val
	case "bgp_originator_id":
		r.OriginatorID = val
	case "bgp_cluster_list":
		r.ClusterList = val
	case "bgp_aggregator":
		r.Aggregator = val
	case "bgp_atomic_aggr":
		r.AtomicAggregate = true
	case "bgp_otc":
		r.OnlyToCustomer = val
	case "bgp_aigp":
		r.AIGP = val
	case "preference", "from", "Internal route handling values": // known, or of no use
	default:
		if strings.HasPrefix(key, "axion_") {
			return // notes of the configuration to itself
		}
		r.Other = append(r.Other, text)
	}
}

// find returns the name of the protocol for a neighbor that exists only while
// it is connected, or whose interface is missing.
func (d Daemon) find(ctx context.Context, instance string, neighbor netip.Addr) (string, error) {
	l, _ := d.Sessions(ctx)
	name, found := "", []string{}
	for _, s := range l {
		if s.Instance == instance && SameNeighbor(s.Neighbor, neighbor) {
			name, found = s.protocol, append(found, s.Neighbor)
		}
	}
	switch len(found) {
	case 0:
		return "", fmt.Errorf("%w: there is no neighbor %s", ErrQuery, neighbor)
	case 1:
		return name, nil
	}
	return "", fmt.Errorf("%w: there are several neighbors with this address: %s", ErrQuery, strings.Join(found, ", "))
}

// SameNeighbor tells whether the address of a session is the wanted one. The
// interface only matters if it is given.
func SameNeighbor(session string, want netip.Addr) bool {
	a, err := netip.ParseAddr(session)
	if want.Zone() == "" {
		a = a.WithZone("")
	}
	return err == nil && a == want
}

// Symbol is the prefix that makes names of an instance unique. The names of
// instances have no underscores.
func Symbol(instance string) string {
	if instance == "" {
		return ""
	}
	return "vrf_" + strings.ReplaceAll(instance, "-", "_m") + "__"
}

// RangeName is the name of the protocol that listens for neighbors in a
// prefix. Those that connect get this name with a number.
func RangeName(instance string, p netip.Prefix) string {
	return Symbol(instance) + "bgp_range_" + strings.NewReplacer(".", "_", ":", "_", "/", "_").Replace(p.String())
}

var zone = regexp.MustCompile(`^[a-z0-9.]{1,15}$`)

// parseNeighbor reads the address of a neighbor, with the interface if it is
// link-local. Package netip accepts any text as interface, even several lines, and
// it becomes a part of commands for BIRD.
func parseNeighbor(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" && !zone.MatchString(a.Zone()) {
		return netip.Addr{}, queryError("%q is not the address of a neighbor", s)
	}
	return a, nil
}

// checkInstance refuses names that no instance can have, as they become a part of
// commands as well.
func checkInstance(name string) error {
	if name == "" {
		return nil
	}
	if _, err := vrf.NameType.Parse(name); err != nil {
		return queryError("%w", err)
	}
	return nil
}

// ProtocolName is the name of the protocol for a BGP neighbor.
func ProtocolName(instance string, neighbor netip.Addr) string {
	return Symbol(instance) + "bgp_" + strings.NewReplacer(".", "_", ":", "_", "%", "_on_").Replace(neighbor.String())
}

// TableName is the name of a routing table.
func TableName(instance string, v4 bool) string {
	family := "6"
	if v4 {
		family = "4"
	}
	if instance == "" {
		return "master" + family
	}
	return Symbol(instance) + "master" + family
}

// instanceOf returns the family and instance of a table.
func instanceOf(table string) (instance, family string) {
	rest, ok := strings.CutPrefix(table, "vrf_")
	if ok {
		instance, table, _ = strings.Cut(rest, "__")
		instance = strings.ReplaceAll(instance, "_m", "-")
	}
	switch table {
	case "master4":
		return instance, "inet"
	case "master6":
		return instance, "inet6"
	}
	return instance, table
}
