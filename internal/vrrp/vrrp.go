// Package vrrp shares addresses between routers, of which one is active (RFC 9568).
//
// The address moves between the routers without the MAC address that the standard gives it.
// That one would need an interface of its own, which no rule of the firewall matches, and
// most hypervisors drop its packets. Instead, the new router tells everybody in the network.
package vrrp

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/supervise"
)

// Group is an address, or several, that routers share on an interface. IPv4 and IPv6 have
// groups of their own, which may have the same number.
type Group struct {
	Interface string
	ID        uint8
	V6        bool
	Instance  string
	Addresses []netip.Addr
	Priority  uint8
	Interval  time.Duration
	Preempt   bool
	Delay     time.Duration
	Track     []Track
	// Draining lets any other router that is ready have the addresses. This one only keeps them
	// while there is none.
	Draining bool
}

// Track is something without which another router is the better one.
type Track struct {
	Interface string       // either this
	Route     netip.Prefix // or that
	// Cost is taken from the priority, 0 for all but 1 of it.
	Cost int
}

func (t Track) String() string {
	if t.Interface != "" {
		return "interface " + t.Interface
	}
	return "route " + t.Route.String()
}

type key struct {
	name string
	id   uint8
	v6   bool
}

func (g Group) key() key { return key{g.Interface, g.ID, g.V6} }

// States of a router in a group.
const (
	Active  = "active"
	Standby = "standby"
	Down    = "down"
)

// Status is how a group does on this router.
type Status struct {
	Interface string       `json:"interface"`
	Group     int          `json:"group"`
	Family    string       `json:"family"`
	Instance  string       `json:"instance,omitempty"`
	Addresses []netip.Addr `json:"addresses"`
	State     string       `json:"state"`
	// Priority is that of now, Configured the one without problems.
	Priority   int `json:"priority"`
	Configured int `json:"configured_priority"`
	// Router is the active one, if somebody is known to be.
	Router  string    `json:"router,omitempty"`
	Since   time.Time `json:"since"`
	Reason  string    `json:"reason"`
	Changes uint64    `json:"changes"`
	// Missing is what this router watches and does not have.
	Missing []string `json:"missing,omitempty"`
	// Draining tells that it gives way to others, for maintenance.
	Draining bool `json:"draining,omitempty"`
}

// Link is an interface as the kernel has it.
type Link struct {
	Index     int
	MAC       net.HardwareAddr
	Running   bool
	Addresses []Address
}

// Address of an interface.
type Address struct {
	netip.Prefix
	Temporary bool // it has a limited lifetime
}

// Net is the kernel.
type Net interface {
	// Links returns those of the interfaces that exist.
	Links(names []string) (map[string]*Link, error)
	// SetAddress adds an address that goes away by itself, or makes it stay longer.
	SetAddress(index int, a netip.Addr, lifetime time.Duration) error
	DeleteAddress(index int, a netip.Addr) error
	// Send sends a packet to a MAC address.
	Send(index int, p frame) error
	// Listen calls ready once it listens, and then hear for everything that others send,
	// until ctx ends.
	Listen(ctx context.Context, index int, v6 bool, ready func(), hear func(from netip.Addr, packet []byte)) error
}

const (
	poll = time.Second
	// repeat is how often a router tells everybody that it has the address. Single packets may
	// be lost.
	repeat = 3
	// remind is how often it does so later. Its clock may have stood still together with it, so
	// that it does not know that it was replaced for a moment.
	remind = time.Minute
	// refresh is how often addresses are told to stay.
	refresh = 3 * time.Second
	// away is how long this router keeps out after it has given up.
	away = time.Minute
	// patience is how long the start waits for the first answer about tracked routes. The
	// addresses from before a restart of the daemon must not expire meanwhile.
	patience = 3 * time.Second
	// A router that runs already waits longer, as BIRD is busy after a commit.
	runningPatience = 10 * time.Second
	// deaf is how long an active router goes on that does not hear others, until its listener is back.
	deaf = 3 * time.Second
	// maxLogs is how much each group may log in a minute. Anybody in the network can make
	// the state change, and other messages must not get lost.
	maxLogs = 10
)

// Agent takes part in all groups.
type Agent struct {
	Log   *slog.Logger
	Parts *supervise.Supervisor
	Net   Net
	// HasRoute tells whether there is a route to exactly this prefix.
	HasRoute func(ctx context.Context, instance string, p netip.Prefix) (bool, error)

	mu      sync.Mutex
	groups  []Group
	routers map[key]*router
	hears   map[port]int // the index of the interface where it listens
	routes  map[route]*tracked
	left    time.Time // when this router has given up
	unread  bool      // the interfaces, the last time
	changed chan struct{}
	ask     chan struct{}
}

// tracked is what is known about a route.
type tracked struct {
	since    time.Time // somebody wants to know
	answered bool
	there    bool
}

// route is one that groups track.
type route struct {
	instance string
	prefix   netip.Prefix
}

// New returns an agent that does nothing before Run and Configure.
func New(log *slog.Logger, parts *supervise.Supervisor, n Net) *Agent {
	return &Agent{Log: log, Parts: parts, Net: n, routers: map[key]*router{}, hears: map[port]int{}, routes: map[route]*tracked{}, changed: make(chan struct{}, 1), ask: make(chan struct{}, 1)}
}

// router is this router in one group.
type router struct {
	Group
	m       machine
	running bool
	link    *Link
	kept    time.Time // the addresses were told to stay
	tell    int       // how often to tell everybody
	told    time.Time
	deaf    time.Time // since when it does not hear others, if it does not
	strange time.Time // somebody has shared other addresses
	minute  time.Time
	logs    int // since then

	since   time.Time
	reason  string
	changes uint64
	missing []string
}

// Configure sets the groups. Those that stay the same notice nothing.
func (a *Agent) Configure(groups []Group) {
	a.mu.Lock()
	a.groups = groups
	a.mu.Unlock()
	wake(a.changed)
	wake(a.ask)
}

func wake(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default: // it is about to
	}
}

// Status lists the groups by interface.
func (a *Agent) Status() []Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []Status{}
	for _, r := range a.routers {
		s := Status{Interface: r.Interface, Group: int(r.ID), Family: map[bool]string{false: "inet", true: "inet6"}[r.V6], Instance: r.Instance, Addresses: slices.Clone(r.Addresses),
			State: Down, Priority: int(r.m.priority), Configured: int(r.Priority), Since: r.since, Reason: r.reason, Changes: r.changes, Missing: slices.Clone(r.missing), Draining: r.Draining}
		switch {
		case r.running && r.m.active:
			s.State, s.Router = Active, r.m.local.String()
		case r.running:
			s.State = Standby
			if r.m.peer.IsValid() && r.m.peerPriority > 0 {
				s.Router = r.m.peer.String()
			}
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(x, y Status) int {
		return cmp.Or(cmp.Compare(len(x.Interface), len(y.Interface)), strings.Compare(x.Interface, y.Interface), cmp.Compare(x.Group, y.Group), strings.Compare(x.Family, y.Family))
	})
	return out
}

// GiveUp passes all addresses to others, before this router goes away for a while.
func (a *Agent) GiveUp() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.left = time.Now()
	for _, r := range a.routers {
		a.halt(r, "this router is going down")
	}
}

// Run works until ctx ends.
func (a *Agent) Run(ctx context.Context) {
	for ctx.Err() == nil {
		a.serve(ctx)
		select {
		case <-ctx.Done():
		case <-a.changed:
		}
	}
}

// heard is a packet from somebody else.
type heard struct {
	name string
	from netip.Addr
	what advertisement
}

// port is where groups of one family listen.
type port struct {
	name string
	v6   bool
}

type listener struct {
	index  int
	handle *supervise.Handle
}

// serve works until there are no groups. If ctx ends, the addresses stay: the daemon is back
// before anybody misses it, or the kernel removes them.
func (a *Agent) serve(ctx context.Context) {
	news := make(chan heard, 64)
	listeners := map[port]listener{}
	ctx, cancel := context.WithCancel(ctx)
	asked := make(chan struct{})
	supervise.Go("vrrp", func() {
		defer close(asked)
		a.askRoutes(ctx)
	})
	defer func() {
		cancel()
		<-asked
		for _, l := range listeners {
			l.handle.Stop()
		}
	}()
	for ctx.Err() == nil {
		a.refresh(time.Now())
		a.listen(ctx, listeners, news)
		a.mu.Lock()
		n := len(a.groups)
		a.mu.Unlock()
		if n == 0 {
			return
		}
		again := time.NewTimer(poll)
		for waiting := true; waiting; {
			next := time.NewTimer(time.Until(a.next()))
			select {
			case <-ctx.Done():
				waiting = false
			case <-a.changed:
				waiting = false
			case <-again.C:
				waiting = false
			case h := <-news:
				a.hear(h, time.Now())
			case <-next.C:
				// Whoever has spoken already is not silent, however late it is.
				for more := true; more; {
					select {
					case h := <-news:
						a.hear(h, time.Now())
					default:
						more = false
					}
				}
				a.tick(time.Now())
			}
			next.Stop()
		}
		again.Stop()
	}
}

// listen opens what is missing and closes what nobody needs any more.
func (a *Agent) listen(ctx context.Context, open map[port]listener, news chan<- heard) {
	want := map[port]int{}
	a.mu.Lock()
	for _, r := range a.routers {
		if r.link != nil {
			want[port{r.Interface, r.V6}] = r.link.Index
		}
	}
	a.mu.Unlock()
	for p, l := range open {
		if want[p] != l.index {
			l.handle.Stop()
			delete(open, p)
		}
	}
	for p, index := range want {
		if _, ok := open[p]; ok {
			continue
		}
		part := "vrrp:" + p.name
		if p.v6 {
			part += ":inet6"
		}
		open[p] = listener{index, a.Parts.Go(ctx, supervise.Part{Name: part, Help: "Hears the other routers that share an address", Run: func(ctx context.Context) error {
			defer a.listens(p, 0)
			return a.Net.Listen(ctx, index, p.v6, func() { a.listens(p, index) }, func(from netip.Addr, b []byte) {
				what, err := parse(b, from)
				if err != nil {
					a.Log.Debug("ignored a packet", "interface", p.name, "from", from, "error", err)
					return
				}
				select {
				case news <- heard{p.name, from, what}:
				default: // a flood
				}
			})
		}})}
	}
}

// listens remembers where others can be heard. A router that is deaf must not become active.
func (a *Agent) listens(p port, index int) {
	a.mu.Lock()
	a.hears[p] = index
	if index == 0 {
		delete(a.hears, p)
	}
	a.mu.Unlock()
	wake(a.changed)
}

// askRoutes looks for the tracked routes until ctx ends. BIRD may take long to answer, which
// must not keep the router from speaking.
func (a *Agent) askRoutes(ctx context.Context) {
	for ctx.Err() == nil {
		want := map[route]*tracked{}
		a.mu.Lock()
		for _, g := range a.groups {
			for _, t := range g.Track {
				if t.Interface == "" {
					r := route{g.Instance, t.Route}
					want[r] = a.route(r, time.Now())
				}
			}
		}
		maps.DeleteFunc(a.routes, func(r route, _ *tracked) bool { return want[r] == nil })
		a.mu.Unlock()
		wait := poll
		for r, t := range want {
			there, err := a.HasRoute(ctx, r.instance, r.prefix)
			if ctx.Err() != nil {
				return
			}
			a.mu.Lock()
			news := err == nil && (!t.answered || there != t.there)
			if err == nil { // else BIRD restarts. What was true before is the best guess
				t.answered, t.there = true, there
			} else if !t.answered {
				wait = poll / 5
			}
			a.mu.Unlock()
			if news {
				wake(a.changed)
			}
		}
		select {
		case <-ctx.Done():
		case <-a.ask:
		case <-time.After(wait):
		}
	}
}

// route returns what is known about it.
func (a *Agent) route(r route, now time.Time) *tracked {
	if a.routes[r] == nil {
		a.routes[r] = &tracked{since: now}
	}
	return a.routes[r]
}

// next is when something has to be done.
func (a *Agent) next() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	t := time.Now().Add(poll)
	for _, r := range a.routers {
		if r.running && r.m.next.Before(t) {
			t = r.m.next
		}
		if x := r.told.Add(r.gap()); r.running && r.m.active && r.tell > 0 && x.Before(t) {
			t = x
		}
	}
	return t
}

// gap is the time between two claims, however often others make this router repeat them.
func (r *router) gap() time.Duration { return min(r.Interval, time.Second) * 9 / 10 }

func (a *Agent) tick(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range a.routers {
		if r.running {
			a.do(r, r.m.tick(now), now)
		}
	}
}

func (a *Agent) hear(h heard, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.routers[key{h.name, h.what.id, h.from.Is6()}]
	if r == nil || !r.running || h.from == r.m.local {
		return
	}
	if now.Sub(r.strange) > time.Hour && !same(h.what.addresses, r.Addresses) {
		r.strange = now
		a.log(r).Warn("another router shares other addresses in this group", "router", h.from, "addresses", h.what.addresses)
	}
	a.do(r, r.m.hear(now, h.what, h.from), now)
}

func same(x, y []netip.Addr) bool {
	x, y = slices.Clone(x), slices.Clone(y)
	slices.SortFunc(x, netip.Addr.Compare)
	slices.SortFunc(y, netip.Addr.Compare)
	return slices.Equal(x, y)
}

func (a *Agent) log(r *router) *slog.Logger {
	return a.Log.With("interface", r.Interface, "group", r.ID, "family", map[bool]string{false: "inet", true: "inet6"}[r.V6])
}

// state remembers a change for people.
func (a *Agent) state(r *router, state, why string, now time.Time) {
	r.since, r.reason = now, why
	r.changes++
	if now.Sub(r.minute) >= time.Minute {
		r.minute, r.logs = now, 0
	}
	if r.logs++; r.logs > maxLogs {
		return
	}
	a.log(r).Info("state has changed", "state", state, "reason", why)
}

// do carries out what the machine wants.
func (a *Agent) do(r *router, x action, now time.Time) {
	failed := func(what string, err error) {
		if err != nil {
			a.log(r).Warn(what, "error", err)
		}
	}
	if x.Active {
		r.tell, r.told = repeat, time.Time{}
		a.state(r, Active, x.Why, now)
		failed("cannot add the address", a.keep(r, now))
	}
	if x.Send != nil {
		b := advertisement{id: r.ID, priority: *x.Send, interval: r.Interval, addresses: r.Addresses}.bytes(r.m.local)
		if err := a.Net.Send(r.link.Index, packet(r.m.local, b)); err != nil {
			a.log(r).Debug("cannot send", "error", err)
		}
	}
	if x.Passive {
		for _, v := range r.Addresses {
			failed("cannot remove the address", a.Net.DeleteAddress(r.link.Index, v))
		}
		r.tell = 0
		if x.Why != "" {
			a.state(r, Standby, x.Why, now)
		}
		return
	}
	if !r.running || !r.m.active {
		return
	}
	if x.Claim {
		r.tell = repeat
	} else if r.tell == 0 && now.Sub(r.told) >= remind {
		r.tell = 1
	}
	if r.tell > 0 && now.Sub(r.told) >= r.gap() {
		r.tell--
		r.told = now
		for _, v := range r.Addresses {
			if err := a.Net.Send(r.link.Index, claim(v, r.link.MAC)); err != nil {
				a.log(r).Debug("cannot send", "error", err)
			}
		}
	}
	if now.Sub(r.kept) >= refresh {
		failed("cannot keep the address", a.keep(r, now))
	}
}

// keep adds the addresses, or makes them stay. They go away if nobody does this any more,
// after others have noticed that this router is silent.
func (a *Agent) keep(r *router, now time.Time) error {
	r.kept = now
	lifetime := max(3*refresh, 4*r.Interval)
	var errs []error
	for _, v := range r.Addresses {
		errs = append(errs, a.Net.SetAddress(r.link.Index, v, lifetime))
	}
	return errors.Join(errs...)
}

// halt stops to take part. Others hear about it.
func (a *Agent) halt(r *router, why string) {
	if r.running {
		a.do(r, r.m.stop(), time.Now())
		r.running = false
		a.state(r, Down, why, time.Now())
		return
	}
	if r.reason != why {
		r.reason, r.since = why, time.Now()
	}
}

// refresh compares the groups with the configuration and the interfaces.
func (a *Agent) refresh(now time.Time) {
	a.mu.Lock()
	groups := slices.Clone(a.groups)
	a.mu.Unlock()
	var names []string
	for _, g := range groups {
		names = append(names, g.Interface)
		for _, t := range g.Track {
			if t.Interface != "" {
				names = append(names, t.Interface)
			}
		}
	}
	slices.Sort(names)
	var links map[string]*Link
	var err error
	if len(names) > 0 {
		links, err = a.Net.Links(slices.Compact(names))
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil && !a.unread {
		a.Log.Warn("cannot read the interfaces", "error", err)
	}
	if a.unread = err != nil; a.unread {
		return // the next time
	}
	want := map[key]bool{}
	for _, g := range groups {
		want[g.key()] = true
	}
	for k, r := range a.routers {
		if !want[k] {
			a.halt(r, "not configured")
			delete(a.routers, k)
		}
	}
	for _, g := range groups {
		r := a.routers[g.key()]
		if r == nil {
			r = &router{since: now, reason: "starting"}
			a.routers[g.key()] = r
		}
		a.adjust(r, g, now)
		// Before the answer, no router must give up addresses because of this.
		if missing, known := a.missing(r, links, now); known {
			r.missing = nil
			priority := int(g.Priority)
			for _, t := range missing {
				r.missing = append(r.missing, t.String())
				if priority -= t.Cost; t.Cost == 0 {
					priority = 1
				}
			}
			if g.Draining {
				priority = min(priority, drainingPriority)
			}
			r.m.setPriority(now, uint8(max(priority, 1)))
		} else if !r.running {
			continue
		}
		a.watch(r, links[g.Interface], now)
	}
}

// missing lists what a group tracks and does not have. It is not known before all routes were
// asked for. Who does not answer for long has none.
func (a *Agent) missing(r *router, links map[string]*Link, now time.Time) (out []Track, known bool) {
	limit := patience
	if r.running {
		limit = runningPatience
	}
	known = true
	for _, t := range r.Track {
		var there bool
		if t.Interface != "" {
			l := links[t.Interface]
			there = l != nil && l.Running
		} else {
			x := a.route(route{r.Instance, t.Route}, now)
			there = x.there
			known = known && (x.answered || now.Sub(x.since) >= limit)
		}
		if !there {
			out = append(out, t)
		}
	}
	return out, known
}

// adjust takes over a changed configuration.
func (a *Agent) adjust(r *router, g Group, now time.Time) {
	old := r.Addresses
	r.Group = g
	r.m.id, r.m.interval, r.m.preempt, r.m.delay = g.ID, g.Interval, g.Preempt, g.Delay
	if !r.running || !r.m.active || slices.Equal(old, g.Addresses) {
		return
	}
	for _, v := range old {
		if !slices.Contains(g.Addresses, v) {
			if err := a.Net.DeleteAddress(r.link.Index, v); err != nil {
				a.log(r).Warn("cannot remove the address", "error", err)
			}
		}
	}
	r.tell, r.told, r.kept, r.m.next = repeat, time.Time{}, time.Time{}, now
}

// watch starts or stops a router with its interface.
func (a *Agent) watch(r *router, l *Link, now time.Time) {
	if now.Sub(a.left) < away {
		return
	}
	var local netip.Addr
	hears := false
	if l != nil {
		local = l.local(r.Addresses)
		if hears = a.hears[port{r.Interface, r.V6}] == l.Index; hears {
			r.deaf = time.Time{}
		} else if r.deaf.IsZero() {
			r.deaf = now
		}
	}
	if r.running && (l == nil || l.Index != r.link.Index) {
		r.running = false // together with its addresses
		a.state(r, Down, "the interface is gone", now)
	}
	switch {
	case l == nil:
		r.link = nil
		a.halt(r, "there is no such interface")
		return
	case !l.Running:
		a.halt(r, "the interface is down")
		r.link = l
		return
	case !hears && (!r.running || !r.m.active || now.Sub(r.deaf) >= deaf):
		a.halt(r, "cannot hear the other routers yet")
		r.link = l
		return
	case !local.IsValid():
		a.halt(r, "this router has no address in the network")
		r.link = l
		return
	}
	if r.link != nil && r.link.MAC.String() != l.MAC.String() {
		r.tell, r.told = repeat, time.Time{}
	}
	r.link = l
	r.m.local = local
	if r.running {
		if r.m.active && !l.has(r.Addresses) { // somebody has removed them
			if err := a.keep(r, now); err != nil {
				a.log(r).Warn("cannot add the address", "error", err)
			}
		}
		return
	}
	r.running = true
	r.m.active, r.m.peer = false, netip.Addr{}
	if l.has(r.Addresses) {
		a.do(r, r.m.resume(now), now)
		return
	}
	a.do(r, r.m.start(now), now)
	a.state(r, Standby, "waits for the active router", now)
}

// local is the address that this router speaks from.
func (l *Link) local(shared []netip.Addr) netip.Addr {
	for _, a := range l.Addresses {
		x := a.Addr()
		// Shared addresses, also those of other groups, and those of DHCP are temporary.
		if a.Temporary || x.Is6() != shared[0].Is6() {
			continue
		}
		if x.Is6() && x.IsLinkLocalUnicast() || x.Is4() && a.Contains(shared[0]) {
			return x
		}
	}
	return netip.Addr{}
}

// has tells whether the router has the shared addresses already.
func (l *Link) has(shared []netip.Addr) bool {
	return !slices.ContainsFunc(shared, func(v netip.Addr) bool {
		return !slices.ContainsFunc(l.Addresses, func(a Address) bool { return a.Addr() == v && a.Temporary })
	})
}
