// Package dyndns lets names in DNS point to addresses of this router.
package dyndns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/dnsprovider"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/supervise"
)

const (
	firstRetry = time.Minute
	lastRetry  = time.Hour
	// compareTime is how often the records are compared with what they should be.
	compareTime = 6 * time.Hour
	updateTime  = time.Minute
	// staleTime is more than routers may take to renew their addresses, which is 30 minutes.
	staleTime = 2 * time.Hour
	// settleTime is how long to wait for more changes: addresses often come in groups.
	settleTime = 5 * time.Second
	// longestMark is what the cheapest plan of Cloudflare allows.
	longestMark = 100
)

// ErrUnknown tells that there is no such name in the configuration.
var ErrUnknown = errors.New("no such name")

// Name is a name that points to this router.
type Name struct {
	Name      string
	Provider  string // its name in the configuration
	Token     string
	Interface string
	IPv4      bool
	IPv6      bool
	Private   bool // also addresses that only work in a local network
	TTL       int  // in seconds
	Owner     string
}

// mark tells our records from those of others, and of other routers.
func (n Name) mark() string {
	m := "axion " + n.Owner
	return m[:min(len(m), longestMark)]
}

// Status describes a name.
type Status struct {
	Name      string `json:"name"`
	Provider  string `json:"provider"`
	Interface string `json:"interface"`
	// Addresses are those that the provider has confirmed.
	Addresses   []netip.Addr `json:"addresses"`
	Updated     time.Time    `json:"updated,omitzero"` // when a record was last changed
	Error       string       `json:"error,omitempty"`
	NextAttempt time.Time    `json:"next_attempt,omitzero"`
}

// Records changes the records of a provider.
type Records interface {
	Zone(ctx context.Context, name string) (dnsprovider.Zone, error)
	List(ctx context.Context, z dnsprovider.Zone, name string) ([]dnsprovider.Record, error)
	Create(ctx context.Context, z dnsprovider.Zone, r dnsprovider.Record) (id string, err error)
	Update(ctx context.Context, z dnsprovider.Zone, r dnsprovider.Record) error
	Delete(ctx context.Context, z dnsprovider.Zone, id string) error
}

// Manager keeps the records up to date. Without names it only waits.
type Manager struct {
	Log *slog.Logger
	// Addresses returns the addresses of an interface, the best ones first.
	Addresses func(name string) ([]netif.Lasting, error)
	// Watch calls changed once it watches and after addresses have changed, until ctx ends.
	Watch func(ctx context.Context, changed func()) error
	// Records returns access to what a token allows.
	Records func(token string) Records

	settle, rewatch time.Duration // for tests

	mu      sync.Mutex
	entries map[string]*entry
	wake    chan struct{}
}

type entry struct {
	Name
	published []netip.Addr
	updated   time.Time
	err       error
	pause     time.Duration
	next      time.Time
	adopt     bool
	tried     []netip.Addr // in the last attempt
	fresh     bool         // somebody wants the best address, whatever there was before
	// chosen is what this was, for families where it did not work yet.
	chosen []netip.Addr
	asked  int // how often somebody wanted an update
}

// past is what the choice of an address depends on besides the addresses that are there.
type past struct {
	chosen, published, tried []netip.Addr
	fresh                    bool
}

// past must be called with the lock.
func (e *entry) past() past { return past{e.chosen, e.published, e.tried, e.fresh} }

func (m *Manager) signal() chan struct{} {
	if m.wake == nil {
		m.wake = make(chan struct{}, 1)
	}
	return m.wake
}

func (m *Manager) poke() {
	select {
	case m.signal() <- struct{}{}:
	default: // one is waiting already
	}
}

// Configure replaces the names.
func (m *Manager) Configure(l []Name) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.entries
	m.entries = map[string]*entry{}
	for _, n := range l {
		if o := old[n.Name]; o != nil && reflect.DeepEqual(o.Name, n) {
			m.entries[n.Name] = o
			continue
		}
		m.entries[n.Name] = &entry{Name: n}
	}
	m.poke()
}

// Update compares a name with its provider now. With adopt, it also takes over records
// that somebody else has made.
func (m *Manager) Update(name string, adopt bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[name]
	if e == nil {
		return fmt.Errorf("%w: %s", ErrUnknown, name)
	}
	e.next, e.pause, e.adopt, e.fresh = time.Time{}, 0, adopt, true
	e.asked++
	m.poke()
	return nil
}

// Status lists the names.
func (m *Manager) Status() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Status{}
	for _, e := range m.entries {
		s := Status{Name: e.Name.Name, Provider: e.Provider, Interface: e.Interface, Addresses: append([]netip.Addr{}, e.published...), Updated: e.updated}
		if e.err != nil {
			s.Error, s.NextAttempt = e.err.Error(), e.next
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b Status) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Run keeps the records up to date until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	m.mu.Lock()
	wake := m.signal()
	m.mu.Unlock()
	if m.settle == 0 {
		m.settle = settleTime
	}
	if m.rewatch == 0 {
		m.rewatch = firstRetry
	}
	changed := make(chan struct{}, 1)
	var stop func()
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	for ctx.Err() == nil {
		m.mu.Lock()
		entries := make([]*entry, 0, len(m.entries))
		for _, e := range m.entries {
			entries = append(entries, e)
		}
		m.mu.Unlock()
		switch {
		case len(entries) > 0 && stop == nil:
			stop = m.watch(ctx, changed)
		case len(entries) == 0 && stop != nil:
			stop()
			stop = nil
		}
		var timer <-chan time.Time
		if len(entries) > 0 {
			wait := compareTime
			for _, e := range entries {
				wait = min(wait, m.attempt(ctx, e))
			}
			timer = time.After(wait)
		}
		select {
		case <-ctx.Done():
		case <-wake:
		case <-timer:
		case <-changed:
			select {
			case <-ctx.Done():
			case <-time.After(m.settle):
			}
			select { // these are included
			case <-changed:
			default:
			}
			m.look()
		}
	}
}

// watch reports changes of addresses until stop is called.
func (m *Manager) watch(ctx context.Context, changed chan struct{}) (stop func()) {
	ctx, stop = context.WithCancel(ctx)
	supervise.Go("dynamic DNS", func() {
		for ctx.Err() == nil {
			err := <-supervise.Result("dynamic DNS", func() error {
				return m.Watch(ctx, func() {
					select {
					case changed <- struct{}{}:
					default: // one is waiting already
					}
				})
			})
			if ctx.Err() != nil {
				return
			}
			m.Log.Warn("cannot watch the addresses", "error", err)
			select {
			case <-ctx.Done():
			case <-time.After(m.rewatch):
			}
		}
	})
	return stop
}

// look makes the names due that have other addresses than at the last attempt. The same ones
// wait for their turn, so that changes of others do not shorten the pause after an error.
func (m *Manager) look() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.entries {
		if want, _ := m.wanted(e.Name, e.past(), nil); !slices.Equal(want, e.tried) { // errors are for the attempt
			e.next, e.pause = time.Time{}, 0
		}
	}
}

// local are networks that do not work on the internet, besides the private ones.
var local = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // customers of providers that lack IPv4 addresses
	netip.MustParsePrefix("192.0.0.0/24"),  // IPv4 over IPv6
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("fec0::/10"),
}

func isLocal(a netip.Addr) bool {
	return a.IsPrivate() || slices.ContainsFunc(local, func(p netip.Prefix) bool { return p.Contains(a) })
}

// replaces tells whether an address takes the place of another one that is still there. After a
// new prefix from the provider, the old address may look valid for days although nothing arrives
// there. But nobody has renewed it since the new one is there. As this cannot be true the other
// way round, a name never moves back and forth.
func replaces(a, old netif.Lasting) bool {
	if isLocal(a.Addr) != isLocal(old.Addr) {
		return isLocal(old.Addr)
	}
	return !old.Static && old.Renewed > staleTime && a.Age < old.Renewed
}

// wanted returns up to one address for each family, or an error if there is none. An address
// stays while it is there, as the order of the others may change at any time.
func (m *Manager) wanted(n Name, before past, own []netip.Addr) (out []netip.Addr, err error) {
	all, err := m.Addresses(n.Interface)
	if err != nil {
		return nil, err
	}
	for _, v4 := range []bool{true, false} {
		var l, private []netif.Lasting
		for _, a := range all {
			switch {
			case a.Is4() != v4 || !a.IsGlobalUnicast() || v4 && !n.IPv4 || !v4 && !n.IPv6:
			case !isLocal(a.Addr):
				l = append(l, a)
			case n.Private:
				private = append(private, a)
			}
		}
		if l = append(l, private...); len(l) == 0 {
			continue
		}
		best := l[0]
		for _, keep := range [][]netip.Addr{before.chosen, before.published, own, before.tried} {
			i := slices.IndexFunc(l, func(a netif.Lasting) bool { return slices.Contains(keep, a.Addr) })
			if i < 0 || before.fresh {
				continue
			}
			best = l[i]
			if i := slices.IndexFunc(l, func(a netif.Lasting) bool { return replaces(a, best) }); i >= 0 {
				best = l[i]
			}
			break
		}
		out = append(out, best.Addr)
	}
	if len(out) == 0 {
		err = fmt.Errorf("%s has no address for it", n.Interface)
	}
	return out, err
}

// attempt updates a name if it is due, and returns when to look again.
func (m *Manager) attempt(ctx context.Context, e *entry) time.Duration {
	m.mu.Lock()
	due, before, adopt, asked := time.Until(e.next), e.past(), e.adopt, e.asked
	m.mu.Unlock()
	if due > 0 {
		return due
	}
	var done []netip.Addr
	changed := false
	want, err := m.wanted(e.Name, before, nil)
	if err == nil {
		end := supervise.Busy(ctx)
		part, cancel := context.WithTimeout(ctx, updateTime)
		want, done, changed, err = m.sync(part, e.Name, before, adopt)
		cancel()
		end()
	}
	if ctx.Err() != nil {
		return 0 // interrupted, which is no failure
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if changed {
		e.updated = time.Now().UTC()
		m.Log.Info("DNS record updated", "name", e.Name.Name, "addresses", done)
	}
	missing := func(l []netip.Addr) []netip.Addr {
		return slices.DeleteFunc(slices.Clone(l), func(a netip.Addr) bool {
			return slices.ContainsFunc(done, func(d netip.Addr) bool { return d.Is4() == a.Is4() })
		})
	}
	if before.fresh {
		before.chosen = want
	}
	e.chosen = missing(before.chosen)
	// A family without an address keeps its record, as it may be back in a moment.
	done = append(done, missing(e.published)...)
	e.published, e.tried = done, want
	if e.asked != asked {
		return 0 // somebody wants another one meanwhile
	}
	e.adopt, e.fresh = false, false // permission to replace something is for now
	if err != nil {
		if e.err == nil || e.err.Error() != err.Error() {
			m.Log.Error("cannot update the DNS record", "name", e.Name.Name, "error", err)
		}
		e.err, e.pause = err, min(max(firstRetry, e.pause*2), lastRetry)
		e.next = time.Now().Add(e.pause)
		return e.pause
	}
	e.err, e.pause, e.next = nil, 0, time.Now().Add(compareTime)
	return compareTime
}

// sync makes the records of a name point to the interface. It returns the addresses that it
// wants there, and those that the records have now.
func (m *Manager) sync(ctx context.Context, n Name, before past, adopt bool) (want, done []netip.Addr, changed bool, err error) {
	c := m.Records(n.Token)
	zone, err := c.Zone(ctx, n.Name)
	var all []dnsprovider.Record
	if err == nil {
		all, err = c.List(ctx, zone, n.Name)
	}
	var own []netip.Addr
	for _, r := range all { // what an earlier run has published
		if a, err := netip.ParseAddr(r.Content); err == nil && r.Comment == n.mark() {
			own = append(own, a)
		}
	}
	want, wantErr := m.wanted(n, before, own) // it may have changed while the provider was asked
	if err = errors.Join(err, wantErr); err != nil {
		return want, nil, false, err
	}
	var errs []error
	for _, a := range want { // a problem with one family must not keep the other
		did, err := syncOne(ctx, c, zone, n, a, all, adopt)
		changed = changed || did
		if err == nil {
			done = append(done, a)
		}
		errs = append(errs, err)
	}
	return want, done, changed, errors.Join(errs...)
}

func syncOne(ctx context.Context, c Records, zone dnsprovider.Zone, n Name, want netip.Addr, all []dnsprovider.Record, adopt bool) (changed bool, err error) {
	r := dnsprovider.Record{Type: "AAAA", Name: n.Name, Content: want.String(), TTL: n.TTL, Comment: n.mark()}
	if want.Is4() {
		r.Type = "A"
	}
	right := func(old dnsprovider.Record) bool {
		a, err := netip.ParseAddr(old.Content)
		return err == nil && a == want
	}
	var own []dnsprovider.Record
	for _, old := range all {
		if old.Type != r.Type {
			continue
		}
		if old.Comment != r.Comment && !adopt {
			return false, fmt.Errorf("the %s record %s is not from this router, and only adopt replaces it", old.Type, old.Content)
		}
		own = append(own, old)
	}
	direct := false // through a proxy, the name would not lead here
	if len(own) == 0 {
		r.Proxied = &direct
		_, err := c.Create(ctx, zone, r)
		return err == nil, err
	}
	// Providers refuse two records that say the same, so one with the address is the one to keep.
	i := max(0, slices.IndexFunc(own, right))
	kept := own[i]
	r.ID = kept.ID
	if kept.Comment != r.Comment {
		r.Proxied = &direct
	}
	// The provider itself chooses the time for records behind its proxy.
	if !right(kept) || kept.TTL != r.TTL && (kept.Proxied == nil || !*kept.Proxied) || kept.Comment != r.Comment {
		if err := c.Update(ctx, zone, r); err != nil {
			return false, err
		}
		changed = true
	}
	for _, old := range slices.Delete(own, i, i+1) {
		if err := c.Delete(ctx, zone, old.ID); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}
