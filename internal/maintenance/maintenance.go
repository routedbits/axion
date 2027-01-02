// Package maintenance takes the router, a neighbor or an interface out of service and back.
// Traffic is moved away first, while all sessions stay up, and only a second step ends them.
//
// It is a state and not part of the configuration, which stays as it is. The features ask for it
// when they are applied.
package maintenance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/gateway"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/supervise"
	"github.com/routedbits/axion/internal/vrrp"
)

// interval is how often the time is compared with the end of the work.
const interval = 5 * time.Second

// ErrRequest marks what cannot be done because of what was asked for.
var ErrRequest = errors.New("bad request")

type refused struct{ error }

func (refused) Is(target error) bool { return target == ErrRequest }

// Target is what is taken out of service. The zero value is the whole router.
type Target struct {
	Instance string `json:"instance,omitempty"`
	// Neighbor is the address of a BGP neighbor, with the interface if it is link-local, or the
	// prefix of a listen-range.
	Neighbor string `json:"neighbor,omitempty"`
	// Interface stands for everything that runs over it. It has no Instance here, as it may be moved
	// to another one.
	Interface string `json:"interface,omitempty"`
}

func neighbor(s *bird.Session) Target { return Target{Instance: s.Instance, Neighbor: s.Neighbor} }

func (t Target) String() string {
	switch {
	case t.Interface != "":
		return "interface " + t.Interface
	case t.Neighbor == "":
		return "the router"
	case t.Instance != "":
		return "neighbor " + t.Neighbor + " in " + t.Instance
	}
	return "neighbor " + t.Neighbor
}

// Work is a target in maintenance.
type Work struct {
	Target
	Text  string    `json:"text,omitempty"`
	Since time.Time `json:"since"`
	Until time.Time `json:"until,omitzero"` // ends by itself
	// Minutes is how long it was to last when that was set.
	Minutes int `json:"minutes,omitempty"`
	// CloseSessions is set once the sessions are closed, and not only without traffic.
	CloseSessions bool `json:"close_sessions"`
	// Kept are the neighbors that cannot send their routes again. Another preference would need
	// a new session, so they keep the one that they have.
	Kept []Target `json:"import_unchanged,omitempty"`
	// Learned are networks of all interfaces that are not in the configuration, such as from DHCP.
	// After a restart, sessions may start before the addresses are there again.
	Learned []Network `json:"learned_networks,omitempty"`
	// Restart is set if the machine restarts once the traffic is gone, and until it is back.
	Restart *Restart `json:"restart,omitempty"`
	// Ending tells that received routes have their preference again, while others still avoid this
	// router. It is never stored: after a crash, the work is over.
	Ending bool `json:"ending,omitempty"`
}

// Network is one that an interface is in.
type Network struct {
	Interface string       `json:"interface"`
	Prefix    netip.Prefix `json:"prefix"`
}

// Scope is what runs over an interface.
type Scope struct {
	Interfaces []string // itself, and those above it
	Neighbors  []Target // and listen-ranges
	Gateways   []gateway.Check
}

// Session is the state of one that is in maintenance.
type Session struct {
	Target
	State string `json:"state"`
	// Active are the routes that are used although others are preferred: there is no other way.
	Active     uint64 `json:"active_routes"`
	Advertised uint64 `json:"advertised_routes"`
	// Interface is missing if the neighbor is not directly connected. Its traffic is that of all
	// neighbors there.
	Interface string       `json:"interface,omitempty"`
	Rates     *netif.Rates `json:"interface_rates,omitempty"`
}

// Status is a target in maintenance and how far it is.
type Status struct {
	Work
	Sessions []Session `json:"sessions"`
	Progress *Progress `json:"progress,omitempty"` // of a restart
	// Groups share addresses with other routers. They do not belong to a neighbor.
	Groups []vrrp.Status `json:"vrrp,omitempty"`
	// Rates are those of an interface in maintenance. They are missing until they are known.
	Rates *netif.Rates `json:"interface_rates,omitempty"`
}

// Routing is the part of BIRD that is needed.
type Routing interface {
	Sessions(ctx context.Context) ([]*bird.Session, error)
	Shutdown(ctx context.Context, which func(*bird.Session) bool, text string) error
}

// Manager remembers what is in maintenance.
type Manager struct {
	File    string // survives a reboot
	Proc    string // /proc
	Log     *slog.Logger
	Routing Routing
	Links   func() ([]netif.Link, error)
	Groups  func() []vrrp.Status // optional
	// Find returns the target that somebody means, or an error if there is none.
	Find func(Target) (Target, error)
	// Scope returns what runs over the interface of some work, as it is configured now.
	Scope func(Work) Scope
	// Own, if set, returns the neighbors with their own policies for received routes. How many they
	// accept in maintenance tells nothing about the rest of the time.
	Own func() []Target
	// Apply makes the features ask for Work.
	Apply func(ctx context.Context) error
	// OnTrial, if set, tells whether the software is new, and the machine may soon restart with
	// the version from before.
	OnTrial func() bool
	// Reboot restarts the machine after a moment.
	Reboot func() error

	now func() time.Time // for tests

	change sync.Mutex // one at a time
	mu     sync.Mutex
	work   []Work
	since  time.Time // when what a restart waits for became true
	stale  bool      // File does not have work, as it could not be written
	over   Scope     // all of the interfaces, as it was applied
}

// Load reads what was in maintenance before. It must run before the configuration is applied.
//
// If the file is damaged, the router is in service: one that nobody can reach would be worse.
// The same for work that another version has stored and this one does not understand. Without the
// part that is unknown, it might be about the whole router.
func (m *Manager) Load() {
	b, err := os.ReadFile(m.File)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var stored []json.RawMessage
	if err == nil {
		err = json.Unmarshal(b, &stored)
	}
	if err != nil {
		m.Log.Error("cannot read what was in maintenance", "error", err)
		return
	}
	var work []Work
	for _, x := range stored {
		var w Work
		d := json.NewDecoder(bytes.NewReader(x))
		d.DisallowUnknownFields()
		if err := d.Decode(&w); err != nil {
			m.Log.Error("cannot read one of those in maintenance, which is in service now", "error", err)
			continue
		}
		work = append(work, w)
	}
	now, changed := m.time(), false
	for i := range work {
		if w := &work[i]; !w.Until.IsZero() {
			// The clock may be wrong until somebody tells the time, and NTP servers may only be
			// reachable once the maintenance is over. It takes no longer than it was to take.
			left := min(w.Until.Sub(now), time.Duration(w.Minutes)*time.Minute)
			w.Until = now.Add(left)
		}
		changed = m.resume(&work[i], now) || changed
	}
	m.remember(work, false)
	if changed {
		if err := m.store(slices.Clone(work)); err != nil {
			m.Log.Warn("another reboot will make the maintenance longer", "error", err)
			m.remember(work, true)
		}
	}
}

// Work returns what is in maintenance.
func (m *Manager) Work() []Work {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.work)
}

func (m *Manager) time() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

func index(work []Work, t Target) int {
	return slices.IndexFunc(work, func(w Work) bool { return w.Target == t })
}

// Start moves traffic away. What is in maintenance already gets another text and end. With a
// duration, it ends by itself.
func (m *Manager) Start(ctx context.Context, t Target, text string, duration time.Duration) error {
	if err := bird.CheckShutdownText(text); err != nil {
		return refused{err}
	}
	if duration < 0 {
		return refused{errors.New("it cannot end before it starts")}
	}
	t, err := m.Find(t)
	if err != nil {
		return refused{err}
	}
	m.change.Lock()
	defer m.change.Unlock()
	ctx = context.WithoutCancel(ctx) // whoever asked may be gone
	now := m.time()
	work := m.Work()
	n := index(work, t)
	if n < 0 || t.Interface != "" {
		l, err := m.Routing.Sessions(ctx)
		if err != nil {
			return err
		}
		w, err := m.begin(work, t, l)
		if err != nil {
			return err
		}
		if n < 0 {
			n, work = len(work), append(work, w)
		} else { // more may run over it by now
			for _, k := range work[n].Kept {
				if !slices.Contains(w.Kept, k) {
					w.Kept = append(w.Kept, k)
				}
			}
			work[n].Learned, work[n].Kept = w.Learned, w.Kept
		}
	}
	w := &work[n]
	if w.Restart != nil {
		return errRestart
	}
	w.Text, w.Until, w.Minutes = text, time.Time{}, int(duration.Minutes())
	if duration > 0 {
		w.Until = now.Add(duration) // also has the monotonic clock, which nobody sets
	}
	if err := m.set(ctx, work); err != nil {
		return err
	}
	m.Log.Info("maintenance starts", "of", t.String(), "text", text, "minutes", int(duration.Minutes()))
	return nil
}

// begin returns new work, next to what is in maintenance already.
func (m *Manager) begin(work []Work, t Target, sessions []*bird.Session) (Work, error) {
	w := Work{Target: t, Since: m.time()}
	if t.Interface != "" {
		links, err := m.Links()
		if err != nil {
			return w, err
		}
		if n := index(work, t); n >= 0 {
			w.Learned = slices.Clone(work[n].Learned)
		}
		// Those of other interfaces count too: a smaller network may be there.
		for _, l := range links {
			if len(l.Dynamic) == 0 {
				continue // the lease may only be gone for a moment
			}
			w.Learned = slices.DeleteFunc(w.Learned, func(n Network) bool { return n.Interface == l.Name })
			for _, p := range l.Dynamic {
				w.Learned = append(w.Learned, Network{l.Name, p})
			}
		}
	}
	mine, others := m.neighbors(w), make([][]Target, len(work))
	for i, o := range work {
		others[i] = m.neighbors(o)
	}
	for _, s := range sessions {
		if s.Up() && !s.Resends() && among(mine, s) && !drained(work, others, s) {
			w.Kept = append(w.Kept, neighbor(s))
		}
	}
	return w, nil
}

// neighbors returns whose sessions some work is about.
func (m *Manager) neighbors(w Work) []Target {
	if w.Interface == "" {
		return []Target{w.Target}
	}
	return m.Scope(w).Neighbors
}

func among(neighbors []Target, s *bird.Session) bool {
	return slices.ContainsFunc(neighbors, func(t Target) bool { return s.Of(t.Instance, t.Neighbor) })
}

// SetDrained remembers what runs over all of the interfaces in maintenance.
func (m *Manager) SetDrained(s Scope) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.over = s
}

// Drained returns everything but the router that is in maintenance, by itself or with an
// interface. Unlike Scope, it does not wait for a commit that takes long.
func (m *Manager) Drained() Scope {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := Scope{Interfaces: unique(m.over.Interfaces), Gateways: unique(m.over.Gateways)}
	neighbors := slices.Clone(m.over.Neighbors)
	for _, w := range m.work {
		if w.Neighbor != "" {
			neighbors = append(neighbors, w.Target)
		}
	}
	out.Neighbors = unique(neighbors)
	return out
}

// unique returns a new list without repetitions.
func unique[T comparable](all []T) (out []T) {
	for _, x := range all {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// drained tells whether a session came up during maintenance, so that its routes are drained
// already. neighbors are those of each work.
func drained(work []Work, neighbors [][]Target, s *bird.Session) bool {
	found := false
	for i, w := range work {
		if among(neighbors[i], s) {
			if slices.Contains(w.Kept, neighbor(s)) {
				return false
			}
			found = true
		}
	}
	return found
}

// CloseSessions closes the BGP sessions of a target that is in maintenance.
func (m *Manager) CloseSessions(ctx context.Context, t Target) error {
	t, n, unlock, err := m.existing(t)
	if err != nil {
		return err
	}
	defer unlock()
	ctx = context.WithoutCancel(ctx)
	work := m.Work()
	if work[n].Restart != nil {
		return errRestart
	}
	if work[n].CloseSessions {
		return nil
	}
	work[n].CloseSessions = true
	// Only this way the neighbors get the text. The configuration then keeps the sessions down.
	neighbors := m.neighbors(work[n])
	if err := m.Routing.Shutdown(ctx, func(s *bird.Session) bool { return among(neighbors, s) }, work[n].Text); err != nil {
		m.Log.Warn("cannot tell all neighbors about the maintenance", "error", err)
	}
	if err := m.set(ctx, work); err != nil {
		return err
	}
	m.Log.Info("sessions are closed for maintenance", "of", t.String(), "text", work[n].Text)
	return nil
}

// Stop returns to service.
func (m *Manager) Stop(ctx context.Context, t Target) error {
	ctx = context.WithoutCancel(ctx) // whoever asked may be gone
	return m.stop(ctx, t, func(w Work) error {
		if w.Restart != nil && !w.Restart.Left.IsZero() {
			return refused{errors.New("the machine is going down already")}
		}
		return nil
	})
}

// errOther means that the work is not the one that was to end.
var errOther = refused{errors.New("the maintenance has changed")}

// stop does so if nothing speaks against it. What cannot be stored ends as well: a router that
// stays out of service would be worse than one that is so again after a reboot. If ctx ends, it only
// stops to wait for routes.
func (m *Manager) stop(ctx context.Context, t Target, check func(Work) error) error {
	t, n, unlock, err := m.existing(t)
	if err != nil {
		return err
	}
	defer unlock()
	old := m.Work()
	if err := check(old[n]); err != nil {
		return err
	}
	work := slices.Delete(slices.Clone(old), n, n+1)
	if err := m.store(work); err != nil {
		m.Log.Error("the maintenance ends, but may begin again after a reboot", "of", t.String(), "error", err)
		m.remember(work, true)
	}
	if err := m.back(ctx, old, work, n); err != nil {
		if again := m.store(old); again != nil {
			m.remember(old, true)
		}
		if again := m.Apply(context.WithoutCancel(ctx)); again != nil {
			m.Log.Error("cannot undo a change of the maintenance", "error", again)
		}
		return err
	}
	m.Log.Info("maintenance is over", "of", t.String())
	return nil
}

// back returns to service what is at n of the work from before, which leaves work.
//
// The neighbors send their routes again one after the other. Until all have, the best way may seem to
// be through one that itself prefers this router, and packets would go back and forth. So others
// only hear that they can use this router once it has its own ways again.
func (m *Manager) back(ctx context.Context, old, work []Work, n int) error {
	whole := context.WithoutCancel(ctx)
	waiting, err := m.resending(whole, old[n], work)
	if err != nil {
		m.Log.Warn("cannot wait for the routes of the neighbors", "error", err)
	}
	if len(waiting) > 0 {
		m.mu.Lock()
		stale := m.stale
		m.mu.Unlock()
		ending := slices.Clone(old)
		ending[n].Ending = true
		m.remember(ending, stale)
		err := m.Apply(whole)
		if err == nil {
			m.await(ctx, waiting)
		}
		m.remember(work, stale)
		if err != nil {
			return err
		}
	}
	return m.Apply(whole)
}

// existing finds what is in maintenance, also if it is not configured any more, and keeps
// others from changing it.
func (m *Manager) existing(t Target) (_ Target, n int, unlock func(), err error) {
	if x, err := m.Find(t); err == nil {
		t = x
	}
	m.change.Lock()
	if n = index(m.Work(), t); n < 0 {
		m.change.Unlock()
		return t, 0, nil, refused{fmt.Errorf("%s is not in maintenance", t)}
	}
	return t, n, m.change.Unlock, nil
}

// set needs the lock for changes. If something fails, everything stays as it was.
func (m *Manager) set(ctx context.Context, work []Work) error {
	old := m.Work()
	err := m.store(work)
	if err == nil {
		err = m.Apply(ctx)
	}
	if err == nil {
		return nil
	}
	if again := errors.Join(m.store(old), m.Apply(ctx)); again != nil {
		m.Log.Error("cannot undo a change of the maintenance", "error", again)
	}
	return err
}

// wall returns the same moment on the clock of today, which may have been set since.
func (m *Manager) wall(t time.Time) time.Time {
	if t.IsZero() {
		return t
	}
	now := m.time()
	return now.Add(t.Sub(now))
}

func (m *Manager) store(work []Work) error {
	for i := range work {
		work[i].Since, work[i].Until = m.wall(work[i].Since), m.wall(work[i].Until)
	}
	b, err := json.Marshal(work)
	if err == nil {
		err = engine.WriteFileAtomic(m.File, b, 0o600)
	}
	if err != nil {
		return fmt.Errorf("cannot save what is in maintenance: %w", err)
	}
	m.remember(work, false)
	return nil
}

// remember keeps work in memory. If it is stale, the file does not have it.
func (m *Manager) remember(work []Work, stale bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.work, m.stale = work, stale
}

// storeAgain writes what could not be written before.
func (m *Manager) storeAgain() {
	m.change.Lock()
	defer m.change.Unlock()
	m.mu.Lock()
	stale := m.stale
	m.mu.Unlock()
	if stale && m.store(m.Work()) == nil {
		m.Log.Info("what is in maintenance could be saved")
	}
}

// Run ends what has an end, until ctx does.
func (m *Manager) Run(ctx context.Context) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		m.expire(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (m *Manager) expire(ctx context.Context) {
	m.tidy(ctx)
	for _, w := range m.Work() {
		m.end(ctx, w)
	}
}

func (m *Manager) tidy(ctx context.Context) {
	defer supervise.Busy(ctx)()
	m.storeAgain()
	moved := func(t time.Time) bool { return m.wall(t).Round(0).Sub(t.Round(0)).Abs() > time.Minute }
	if slices.ContainsFunc(m.Work(), func(w Work) bool { return moved(w.Since) || moved(w.Until) }) {
		// The clock was set. What is stored has to be right after a reboot.
		m.change.Lock()
		if err := m.store(m.Work()); err != nil {
			m.Log.Warn("the end of the maintenance will be wrong after a reboot", "error", err)
		}
		m.change.Unlock()
	}
}

// end stops some work if its time is over, or does the next step of a restart.
func (m *Manager) end(ctx context.Context, w Work) {
	defer supervise.Busy(ctx)()
	if w.Restart != nil {
		m.advance(ctx, w)
		return
	}
	over := func(w Work) bool { return !w.Until.IsZero() && !m.time().Before(w.Until) }
	check := func(w Work) error {
		if !over(w) {
			return errOther
		}
		return nil
	}
	if !over(w) {
		return
	}
	// Somebody may be extending it right now.
	if err := m.stop(ctx, w.Target, check); err != nil && !errors.Is(err, ErrRequest) {
		m.Log.Error("cannot end the maintenance, trying again", "of", w.String(), "error", err)
	}
}

// Status returns what is in maintenance and how much traffic is left.
func (m *Manager) Status(ctx context.Context) ([]Status, error) {
	out := []Status{}
	work := m.Work()
	if len(work) == 0 {
		return out, nil
	}
	l, err := m.Routing.Sessions(ctx)
	if err != nil {
		return nil, err
	}
	links, err := m.Links()
	if err != nil {
		return nil, err
	}
	for _, w := range work {
		w.Since, w.Until = m.wall(w.Since).Truncate(time.Second), m.wall(w.Until).Truncate(time.Second)
		st := Status{Work: w, Sessions: []Session{}}
		if w.Restart != nil {
			p := progress(w.Restart, l, links)
			st.Progress = &p
		}
		if w.Target == (Target{}) && m.Groups != nil {
			st.Groups = m.Groups()
		}
		neighbors := []Target{w.Target}
		if w.Interface != "" {
			scope := m.Scope(w)
			neighbors = scope.Neighbors
			if m.Groups != nil {
				st.Groups = slices.DeleteFunc(m.Groups(), func(g vrrp.Status) bool { return !slices.Contains(scope.Interfaces, g.Interface) })
			}
			if n := slices.IndexFunc(links, func(l netif.Link) bool { return l.Name == w.Interface }); n >= 0 {
				st.Rates = links[n].Rates
			}
		}
		for _, s := range l {
			if !among(neighbors, s) || strings.Contains(s.Neighbor, "/") { // a range is no session
				continue
			}
			x := Session{Target: neighbor(s), State: s.State}
			for _, f := range s.Families {
				x.Active, x.Advertised = x.Active+f.Active, x.Advertised+f.Exported
			}
			if i := connected(links, x.Target); i != nil {
				x.Interface, x.Rates = i.Name, i.Rates
			}
			st.Sessions = append(st.Sessions, x)
		}
		out = append(out, st)
	}
	return out, nil
}

// connected returns the interface that a neighbor is on, or nil if there is none.
func connected(links []netif.Link, t Target) *netif.Link {
	a, err := netip.ParseAddr(t.Neighbor)
	if err != nil {
		return nil
	}
	for n, l := range links {
		if l.Instance != t.Instance {
			continue
		}
		if l.Name == a.Zone() || a.Zone() == "" && slices.ContainsFunc(l.Addresses, func(p netip.Prefix) bool { return p.Contains(a) }) {
			return &links[n]
		}
	}
	return nil
}
