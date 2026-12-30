// Package bird talks to the BIRD routing daemon.
package bird

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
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
)

// line is one line of a reply. Codes 8000 and up are errors.
type line struct {
	code int
	text string
}

// command sends a command and passes the reply to f line by line. f may return
// false to stop early.
func (d Daemon) command(ctx context.Context, cmd string, f func(line) bool) error {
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
	if _, err := fmt.Fprintf(conn, "%s\n", cmd); err != nil {
		return err
	}
	return readReply(r, f)
}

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
	codeProtocol = 1002
	codeNotFound = 8001
)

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
// not change stay up.
func (d Daemon) Configure(ctx context.Context, conf string) error {
	// The directory has the group of the daemon and is setgid.
	if err := engine.WriteFileAtomic(d.Config, []byte(conf), 0o640); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, configureTimeout)
	defer cancel()
	for giveUp := time.Now().Add(d.StartTimeout); ; {
		err := d.command(ctx, "configure", func(line) bool { return true })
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

// Session is the state of a BGP session.
type Session struct {
	Instance    string    `json:"instance,omitempty"`
	Neighbor    string    `json:"neighbor"`
	PeerAS      uint32    `json:"peer_as"`
	LocalAS     uint32    `json:"local_as"`
	Description string    `json:"description,omitempty"`
	State       string    `json:"state"`
	Since       string    `json:"since"` // RFC 3339
	LastError   string    `json:"last_error,omitempty"`
	Families    []*Family `json:"families"`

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
				f.Filtered = n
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
		}
		return true
	})
	return out, err
}

// Clear restarts the session with a neighbor. If soft is set, both sides only
// send their routes again and the session stays up.
func (d Daemon) Clear(ctx context.Context, instance, neighbor string, soft bool) error {
	a, err := netip.ParseAddr(neighbor)
	if err != nil {
		return fmt.Errorf("%w: %q is not an address", ErrQuery, neighbor)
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
		if strings.Contains(l.text, ": not ") || strings.Contains(l.text, "is not") || strings.Contains(l.text, "already disabled") {
			_, why, _ := strings.Cut(l.text, ": ")
			refused = append(refused, why)
		}
		return true
	})
	if err == nil && len(refused) > 0 {
		return fmt.Errorf("%w: %s", ErrQuery, strings.Join(refused, ", "))
	}
	return err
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
		if key != "Routes" || name == "" {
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
var ErrNotKept = fmt.Errorf("%w: what this neighbor sent is only remembered with keep-filtered", ErrQuery)

// Route is one path to a destination.
type Route struct {
	Prefix      string   `json:"prefix"`
	Active      bool     `json:"active"`
	Type        string   `json:"type"`     // unicast, blackhole, unreachable
	Protocol    string   `json:"protocol"` // BGP, static, device
	Preference  int      `json:"preference"`
	NextHops    []string `json:"next_hops"`
	From        string   `json:"from,omitempty"`
	Age         string   `json:"since"`
	ASPath      string   `json:"as_path,omitempty"`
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
	// Limit is the maximum number of paths returned.
	Limit int

	protocol string // of Neighbor, if known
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

var pathLine = regexp.MustCompile(`^(\S*)\s+(\S+) \[(\S+) (\S+)(?: from ([^\]]+))?\]( \*)?.*?\((\d+)`)

// Routes lists routes. more tells whether there were more than q.Limit.
func (d Daemon) Routes(ctx context.Context, q RouteQuery) (routes []*Route, more bool, err error) {
	cmd := "show route all" // the order of its parts does not matter to BIRD
	families := []bool{true, false}
	if q.For != "" {
		addr, errA := netip.ParseAddr(q.For)
		prefix, errP := netip.ParsePrefix(q.For)
		switch {
		case errA == nil && addr.Zone() == "":
			cmd = "show route for " + addr.String() + " all"
			families = []bool{addr.Is4()}
		case errP == nil:
			cmd = "show route " + prefix.Masked().String() + " all"
			families = []bool{prefix.Addr().Is4()}
		default:
			return nil, false, fmt.Errorf("%w: %q is not an address or prefix", ErrQuery, q.For)
		}
	}
	switch q.Family {
	case "":
	case Inet, Inet6:
		v4 := q.Family == Inet
		if !slices.Contains(families, v4) {
			return nil, false, fmt.Errorf("%w: %s is not in family %s", ErrQuery, q.For, q.Family)
		}
		families = []bool{v4}
	default:
		return nil, false, fmt.Errorf("%w: unknown family %q", ErrQuery, q.Family)
	}
	switch q.View {
	case "":
	case Filtered:
		cmd += " filtered"
	case Advertised, Received:
		if q.Neighbor == "" {
			return nil, false, fmt.Errorf("%w: a neighbor is needed", ErrQuery)
		}
	default:
		return nil, false, fmt.Errorf("%w: unknown view %q", ErrQuery, q.View)
	}
	if q.Active {
		if q.View != "" {
			return nil, false, fmt.Errorf("%w: only routes that take part in the selection can be active", ErrQuery)
		}
		cmd += " primary"
	}
	if q.Neighbor != "" {
		a, err := netip.ParseAddr(q.Neighbor)
		if err != nil {
			return nil, false, fmt.Errorf("%w: %q is not an address", ErrQuery, q.Neighbor)
		}
		name := cmp.Or(q.protocol, ProtocolName(q.Instance, a))
		switch q.View {
		case Received:
			routes, more, err = d.received(ctx, cmd, name, families, q.Limit)
			return d.retry(ctx, q, routes, more, err)
		case Advertised:
			cmd += " export " + name
		default:
			cmd += " protocol " + name
		}
	}
	if q.Table != "" {
		cmd += " table " + q.Table
	} else if q.View != Advertised || len(families) == 1 { // or the neighbor tells the tables
		// Without them, BIRD would add all of the RPKI data, which are no routes.
		for _, v4 := range families {
			cmd += " table " + TableName(q.Instance, v4)
		}
	}
	routes, more, err = d.read(ctx, cmd, q.Limit)
	if e := (*Error)(nil); q.View == Advertised && errors.As(err, &e) && strings.Contains(e.Text, "No export channel") {
		return []*Route{}, false, nil // the neighbor does not have this family
	}
	return d.retry(ctx, q, routes, more, err)
}

// received asks for what a neighbor sent, which BIRD has by family.
func (d Daemon) received(ctx context.Context, cmd, protocol string, families []bool, limit int) (routes []*Route, more bool, err error) {
	routes = []*Route{}
	for _, v4 := range families {
		family := ".ipv6"
		if v4 {
			family = ".ipv4"
		}
		if limit > 0 && len(routes) == limit {
			return routes, true, nil // there may be more
		}
		l, m, err := d.read(ctx, cmd+" import table "+protocol+family, max(limit-len(routes), 0))
		var refused *Error
		switch {
		case errors.As(err, &refused) && strings.HasPrefix(refused.Text, "Channel "):
			continue // the session does not have this family
		case errors.As(err, &refused) && strings.HasPrefix(refused.Text, "No import table"):
			return nil, false, ErrNotKept
		case err != nil:
			return nil, false, err
		}
		for _, r := range l {
			// The next hop has not been looked up yet.
			if r.Type == "recursive" {
				r.Type, r.NextHops = "unicast", []string{r.BGPNextHop}
			}
		}
		if routes = append(routes, l...); m {
			return routes, true, nil
		}
	}
	return routes, false, nil
}

// retry repeats a query if the name of the protocol was not the usual one.
func (d Daemon) retry(ctx context.Context, q RouteQuery, routes []*Route, more bool, err error) ([]*Route, bool, error) {
	var refused *Error
	if errors.As(err, &refused) && q.Neighbor != "" && q.protocol == "" {
		// No instance has its name; it may be one that connected to a range.
		if a, _ := netip.ParseAddr(q.Neighbor); a.IsValid() {
			if q.protocol, err = d.find(ctx, q.Instance, a); err != nil {
				return nil, false, err
			}
			return d.Routes(ctx, q)
		}
	}
	return routes, more, err
}

// read runs a command that lists routes.
func (d Daemon) read(ctx context.Context, cmd string, limit int) (routes []*Route, more bool, err error) {
	routes = []*Route{}
	prefix := ""
	err = d.command(ctx, cmd, func(l line) bool {
		if !strings.HasPrefix(l.text, "\t") {
			m := pathLine.FindStringSubmatch(l.text)
			if m == nil {
				return true // table header, end of reply
			}
			if limit > 0 && len(routes) == limit {
				more = true
				return false
			}
			if m[1] != "" {
				prefix = m[1]
			}
			pref, _ := strconv.Atoi(m[7])
			routes = append(routes, &Route{
				Prefix: prefix, Type: m[2], Age: m[4], From: m[5], Active: m[6] != "", Preference: pref, NextHops: []string{},
			})
		} else if len(routes) > 0 {
			routes[len(routes)-1].detail(strings.TrimSpace(l.text))
		}
		return true
	})
	var refused *Error
	if errors.As(err, &refused) && refused.Code == codeNotFound {
		err = nil
	}
	return routes, more, err
}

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
	communities := strings.NewReplacer(", ", ":", ",", ":", "(", "", ")", "")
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
