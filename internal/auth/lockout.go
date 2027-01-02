package auth

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/routedbits/axion/internal/schema"
)

const (
	defaultAttempts = 6
	defaultMinutes  = 10
	// maxSources bounds the memory that an attacker with many addresses can
	// use. The oldest are forgotten first.
	maxSources = 4096
	// IPv6 users have at least a /64, so single addresses mean nothing.
	sourceBits6 = 64
)

// LockoutSchema describes the settings for sources that guess.
func LockoutSchema() *schema.Node {
	return &schema.Node{Name: "lockout", Help: "Block addresses with too many failed logins, for SSH and the API", Children: []*schema.Node{
		{Name: "attempts", Help: fmt.Sprintf("Number of failed logins until an address is blocked (default: %d)", defaultAttempts), Kind: schema.Leaf, Type: schema.Uint(1, 1000)},
		{Name: "minutes", Help: fmt.Sprintf("Minutes that an address is blocked after the last failed login (default: %d)", defaultMinutes), Kind: schema.Leaf, Type: schema.Uint(1, 10080)},
		{Name: "exempt", Help: "Networks that are never blocked", Kind: schema.LeafList, Type: schema.Prefix},
	}}
}

// LockedOutError refuses a login without looking at the credentials.
type LockedOutError struct{ Until time.Time }

func (e LockedOutError) Error() string {
	return "too many failed logins from this address, try again after " + e.Until.UTC().Format("2006-01-02 15:04:05 UTC")
}

type failures struct {
	count int
	last  time.Time
	mixed bool // for more than one user
	Attempt
}

// Services that logins are for.
const (
	SSH = "ssh"
	API = "api"
	// Console is the login on the router itself. Its failures are not counted
	// as a service of their own.
	Console = "console"
)

// Attempt is what somebody tried.
type Attempt struct {
	Service string `json:"service"`
	User    string `json:"user,omitempty"`
}

const maxUser = 32

// Printable makes a name from the network fit for a terminal.
func Printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
	if r := []rune(s); len(r) > maxUser {
		return string(r[:maxUser]) + "..."
	}
	return s
}

// Source is an address, or an IPv6 network, with failed logins.
type Source struct {
	Source   string    `json:"source"`
	Failures int       `json:"failures"`
	Last     time.Time `json:"last"`
	Attempt            // the last one
	// LockedUntil is missing if there were too few failures so far.
	LockedUntil time.Time `json:"locked_until,omitzero"`
}

// SourceOf turns the address of a connection into what is counted. The console
// and other local connections have none.
func SourceOf(remote string) (netip.Prefix, bool) {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return netip.Prefix{}, false
	}
	a := ap.Addr().Unmap().WithZone("")
	bits := a.BitLen()
	if a.Is6() {
		bits = sourceBits6
	}
	p, err := a.Prefix(bits)
	return p, err == nil
}

func (a *Authenticator) lockout() (attempts int, d time.Duration, exempt []string) {
	c := a.Config().Get("system", "login", "lockout")
	return c.Int("attempts", defaultAttempts), time.Duration(c.Int("minutes", defaultMinutes)) * time.Minute, c.Strs("exempt")
}

func isExempt(p netip.Prefix, exempt []string) bool {
	return slices.ContainsFunc(exempt, func(e string) bool { return netip.MustParsePrefix(e).Contains(p.Addr()) })
}

// Admit returns a LockedOutError if a connection comes from a source that has
// failed too often.
func (a *Authenticator) Admit(remote string) error {
	p, ok := SourceOf(remote)
	if !ok {
		return nil
	}
	attempts, d, exempt := a.lockout()
	a.mu.Lock()
	f := a.failed[p]
	a.mu.Unlock()
	if until := f.last.Add(d); f.count >= attempts && a.Now().Before(until) && !isExempt(p, exempt) {
		return LockedOutError{until}
	}
	return nil
}

// Record counts a failed login. A good one makes up for the failures of the same
// user, but not for attempts at others. It
// tells whether this failure has locked the source out.
func (a *Authenticator) Record(remote string, what Attempt, ok bool) (lockedOut bool) {
	p, counts := SourceOf(remote)
	if !counts {
		return false
	}
	attempts, d, exempt := a.lockout()
	now := a.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	what.User = Printable(what.User)
	f := a.failed[p]
	if ok {
		if !f.mixed && f.User == what.User {
			delete(a.failed, p)
		}
		return false
	}
	a.failures++
	if now.After(f.last.Add(d)) {
		f.count, f.mixed = 0, false
	}
	if len(a.failed) >= maxSources && f.last.IsZero() {
		a.forgetOldest(now.Add(-d))
	}
	f = failures{f.count + 1, now, f.mixed || f.count > 0 && f.User != what.User, what}
	a.failed[p] = f
	return f.count == attempts && !isExempt(p, exempt)
}

// forgetOldest removes what does not count any more, and at least one source.
func (a *Authenticator) forgetOldest(expired time.Time) {
	var oldest netip.Prefix
	var last time.Time
	for k, f := range a.failed {
		if f.last.Before(expired) {
			delete(a.failed, k)
		}
		if last.IsZero() || f.last.Before(last) {
			oldest, last = k, f.last
		}
	}
	delete(a.failed, oldest)
}

// Sources lists where failed logins came from, the latest first, and how many
// there were since the start.
func (a *Authenticator) Sources() (out []Source, total uint64) {
	attempts, d, exempt := a.lockout()
	now := a.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	out = []Source{}
	for p, f := range a.failed {
		until := f.last.Add(d)
		if now.After(until) {
			continue
		}
		s := Source{Source: p.String(), Failures: f.count, Last: f.last, Attempt: f.Attempt}
		if p.IsSingleIP() {
			s.Source = p.Addr().String()
		}
		if f.count >= attempts && !isExempt(p, exempt) {
			s.LockedUntil = until
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(x, y Source) int { return cmp.Or(y.Last.Compare(x.Last), cmp.Compare(x.Source, y.Source)) })
	return out, a.failures
}

// Forgive forgets the failures of an address, or all with "". It tells whether
// there were any.
func (a *Authenticator) Forgive(address string) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if address == "" {
		found := len(a.failed) > 0
		clear(a.failed)
		return found, nil
	}
	ip, err := netip.ParseAddr(address)
	if err != nil {
		p, err := netip.ParsePrefix(address) // as it is shown for IPv6
		if err != nil {
			return false, fmt.Errorf("%q is not an address", address)
		}
		ip = p.Addr()
	}
	p, ok := SourceOf(netip.AddrPortFrom(ip, 1).String())
	_, found := a.failed[p]
	delete(a.failed, p)
	return ok && found, nil
}

// Login checks a password for the API and opens a session. service says where
// the user is, API or Console.
func (a *Authenticator) Login(service, remote, name, password string) (token string, id Identity, lockedOut bool, err error) {
	c, lockedOut, err := a.Verify(remote, Attempt{API, name}, password)
	if err != nil {
		return "", Identity{}, lockedOut, err
	}
	return a.Open(name, c, Origin{service, Host(remote)}), Identity{name, parseClass(a.user(name).Str("class"))}, false, nil
}
