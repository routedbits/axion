// Package bird talks to the BIRD routing daemon.
package bird

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jvoss/axion/internal/engine"
)

// Daemon is a running BIRD.
type Daemon struct {
	Socket string
	// Config is the file BIRD was started with.
	Config string
	// StartTimeout is how long Configure waits for the daemon to come up.
	StartTimeout time.Duration
}

const defaultTimeout = 30 * time.Second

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

const codeNotFound = 8001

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
	Neighbor    string    `json:"neighbor"`
	PeerAS      uint32    `json:"peer_as"`
	LocalAS     uint32    `json:"local_as"`
	Description string    `json:"description,omitempty"`
	State       string    `json:"state"`
	Since       string    `json:"since"`
	LastError   string    `json:"last_error,omitempty"`
	Families    []*Family `json:"families"`
}

// Family is the state of an address family of a session.
type Family struct {
	Name     string `json:"name"` // inet or inet6
	Imported uint64 `json:"imported"`
	Filtered uint64 `json:"filtered"`
	Exported uint64 `json:"exported"`
	Active   uint64 `json:"active"`
}

var families = map[string]string{"ipv4": "inet", "ipv6": "inet6"}

// Sessions lists all BGP sessions.
func (d Daemon) Sessions(ctx context.Context) ([]*Session, error) {
	out := []*Session{}
	var cur *Session
	err := d.command(ctx, "show protocols all", func(l line) bool {
		switch l.code {
		case 1002:
			cur = nil
			f := strings.Fields(l.text)
			if len(f) >= 5 && f[1] == "BGP" {
				cur = &Session{Since: f[4], Families: []*Family{}}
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
	key, val, _ := strings.Cut(text, ":")
	val = strings.TrimSpace(val)
	number := func() uint32 { n, _ := strconv.ParseUint(val, 10, 32); return uint32(n) }
	switch key {
	case "Description":
		s.Description = val
	case "BGP state":
		s.State = val
	case "Neighbor address":
		s.Neighbor = val
	case "Neighbor AS":
		s.PeerAS = number()
	case "Local AS":
		s.LocalAS = number()
	case "Last error":
		s.LastError = val
	case "Routes":
		if len(s.Families) == 0 {
			return
		}
		f := s.Families[len(s.Families)-1]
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

// ErrQuery is returned for queries that make no sense.
var ErrQuery = errors.New("invalid query")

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
}

// RouteQuery selects routes.
type RouteQuery struct {
	// For limits the result to one prefix, or the best match of an address.
	For string
	// Neighbor limits the result to routes received from a BGP neighbor.
	Neighbor string
	// Table is a table other than the main ones.
	Table string
	// Limit is the maximum number of paths returned.
	Limit int
}

var pathLine = regexp.MustCompile(`^(\S*)\s+(\S+) \[(\S+) (\S+)(?: from ([^\]]+))?\]( \*)?.*?\((\d+)`)

// Routes lists routes. more tells whether there were more than q.Limit.
func (d Daemon) Routes(ctx context.Context, q RouteQuery) (routes []*Route, more bool, err error) {
	cmd := "show route all"
	if q.For != "" {
		addr, errA := netip.ParseAddr(q.For)
		prefix, errP := netip.ParsePrefix(q.For)
		switch {
		case errA == nil && addr.Zone() == "":
			cmd = "show route for " + addr.String() + " all"
		case errP == nil:
			cmd = "show route " + prefix.Masked().String() + " all"
		default:
			return nil, false, fmt.Errorf("%w: %q is not an address or prefix", ErrQuery, q.For)
		}
	}
	if q.Neighbor != "" {
		a, err := netip.ParseAddr(q.Neighbor)
		if err != nil {
			return nil, false, fmt.Errorf("%w: %q is not an address", ErrQuery, q.Neighbor)
		}
		cmd += " protocol " + ProtocolName(a.WithZone(""))
	}
	if q.Table != "" {
		cmd += " table " + q.Table
	}
	routes = []*Route{}
	prefix := ""
	err = d.command(ctx, cmd, func(l line) bool {
		if !strings.HasPrefix(l.text, "\t") {
			m := pathLine.FindStringSubmatch(l.text)
			if m == nil {
				return true // table header, end of reply
			}
			if q.Limit > 0 && len(routes) == q.Limit {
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
	key, val, _ := strings.Cut(text, ": ")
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
		r.Communities = strings.TrimSpace(r.Communities + " " + strings.NewReplacer(", ", ":", ",", ":", "(", "", ")", "").Replace(val))
	}
}

// ProtocolName is the name of the protocol instance for a BGP neighbor. It
// depends on nothing else, so unrelated changes do not reset sessions.
func ProtocolName(neighbor netip.Addr) string {
	return "bgp_" + strings.NewReplacer(".", "_", ":", "_").Replace(neighbor.String())
}
