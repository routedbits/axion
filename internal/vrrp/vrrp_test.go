package vrrp

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/routedbits/axion/internal/supervise"
	"github.com/routedbits/axion/test/fuzz"
)

// segment is a network between machines that are not there.
type segment struct {
	mu     sync.Mutex
	hosts  []*host
	claims []netip.Addr // who told everybody, by the sender
}

// host is the kernel of a router.
type host struct {
	net     *segment
	mac     net.HardwareAddr
	own     []netip.Prefix
	shared  map[netip.Addr]time.Time // until when
	down    map[string]bool
	hear    map[bool]func(netip.Addr, []byte)
	changes int // additions and removals of addresses
}

func (s *segment) host(n byte) *host {
	h := &host{net: s, mac: net.HardwareAddr{2, 0, 0, 0, 0, n}, shared: map[netip.Addr]time.Time{}, down: map[string]bool{}, hear: map[bool]func(netip.Addr, []byte){},
		own: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, n}), 24), netip.PrefixFrom(netip.AddrFrom16([16]byte{0: 0xfe, 1: 0x80, 15: n}), 64)}}
	s.hosts = append(s.hosts, h)
	return h
}

func (h *host) Links(names []string) (map[string]*Link, error) {
	h.net.mu.Lock()
	defer h.net.mu.Unlock()
	if h.down["links"] {
		return nil, errors.New("interrupted")
	}
	out := map[string]*Link{}
	for _, name := range names {
		out[name] = h.link(name)
	}
	return out, nil
}

func (h *host) link(name string) *Link {
	l := &Link{Index: int(name[3]-'0') + 1, MAC: h.mac, Running: !h.down[name]}
	if name != "eth1" {
		return l
	}
	for _, p := range h.own {
		l.Addresses = append(l.Addresses, Address{Prefix: p})
	}
	for a, until := range h.shared {
		if time.Now().Before(until) {
			// The kernel lists the newest one first.
			l.Addresses = slices.Insert(l.Addresses, 0, Address{netip.PrefixFrom(a, a.BitLen()), true})
		}
	}
	return l
}

func (h *host) SetAddress(_ int, a netip.Addr, d time.Duration) error {
	h.net.mu.Lock()
	defer h.net.mu.Unlock()
	if !time.Now().Before(h.shared[a]) {
		h.changes++
	}
	h.shared[a] = time.Now().Add(d)
	return nil
}

func (h *host) DeleteAddress(_ int, a netip.Addr) error {
	h.net.mu.Lock()
	defer h.net.mu.Unlock()
	h.changes++
	delete(h.shared, a)
	return nil
}

func (h *host) Send(_ int, p frame) error {
	h.net.mu.Lock()
	defer h.net.mu.Unlock()
	if h.down["eth1"] {
		return errors.New("network is down")
	}
	v6 := p.ethertype == typeIPv6
	from, b, err := content(p.payload, v6)
	if err != nil {
		h.net.claims = append(h.net.claims, h.own[0].Addr())
		return nil
	}
	for _, o := range h.net.hosts {
		if f := o.hear[v6]; o != h && !o.down["eth1"] && !o.down["deaf"] && f != nil {
			f(from, b)
		}
	}
	return nil
}

func (h *host) Listen(ctx context.Context, _ int, v6 bool, ready func(), hear func(netip.Addr, []byte)) error {
	h.net.mu.Lock()
	if h.down["listen"] {
		h.net.mu.Unlock()
		return errors.New("out of memory")
	}
	h.hear[v6] = hear
	h.net.mu.Unlock()
	ready()
	<-ctx.Done()
	h.net.mu.Lock()
	delete(h.hear, v6)
	h.net.mu.Unlock()
	return nil
}

var (
	gateway4 = netip.MustParseAddr("192.0.2.1")
	gateway6 = netip.MustParseAddr("fe80::1")
)

// changes are those of addresses, on all hosts.
func (s *segment) changes() (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.hosts {
		n += h.changes
	}
	return n
}

// holders are the last bytes of the routers that have the address.
func (s *segment) holders(a netip.Addr) (out []int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.hosts {
		if time.Now().Before(h.shared[a]) {
			out = append(out, int(h.mac[5]))
		}
	}
	return out
}

func group(priority uint8, track ...Track) []Group {
	g := Group{Interface: "eth1", ID: 10, Addresses: []netip.Addr{gateway4}, Priority: priority, Interval: time.Second, Preempt: true, Track: track}
	g6 := g
	g6.V6, g6.Addresses = true, []netip.Addr{gateway6, netip.MustParseAddr("2001:db8::1")}
	return []Group{g, g6}
}

// daemon starts an agent, and returns what ends it like a crash.
func daemon(t *testing.T, h *host, g []Group) (*Agent, func()) {
	ctx, stop := context.WithCancel(t.Context())
	a := New(slog.New(slog.DiscardHandler), &supervise.Supervisor{}, h)
	a.HasRoute = func(context.Context, string, netip.Prefix) (bool, error) {
		h.net.mu.Lock()
		there, slow, restarts := !h.down["route"], h.down["bird"], h.down["birdc"]
		h.net.mu.Unlock()
		if restarts {
			return false, errors.New("connection refused")
		}
		if slow {
			time.Sleep(2 * time.Second)
			return false, errors.New("timeout")
		}
		return there, nil
	}
	a.Configure(g)
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	return a, func() { stop(); <-done }
}

func TestAgent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &segment{}
		h1, h2 := s.host(11), s.host(12)
		want := func(why string, holders ...int) {
			t.Helper()
			for _, a := range []netip.Addr{gateway4, gateway6} {
				if got := s.holders(a); !slices.Equal(got, holders) {
					t.Errorf("%s: %v has %v, want %v", why, got, a, holders)
				}
			}
		}
		set := func(h *host, what string, down bool) { s.mu.Lock(); h.down[what] = down; s.mu.Unlock() }
		uplink := []Track{{Interface: "eth0"}, {Route: netip.MustParsePrefix("0.0.0.0/0"), Cost: 150}}
		a1, stop1 := daemon(t, h1, group(200, uplink...))
		a2, stop2 := daemon(t, h2, group(100))
		defer func() { stop2() }()
		time.Sleep(10 * time.Second)
		want("the higher priority", 11)
		if l := a1.Status(); len(l) != 2 || l[0].State != Active || l[0].Router != "192.0.2.11" || l[1].Family != "inet6" {
			t.Errorf("%+v", l)
		}
		if l := a2.Status(); l[0].State != Standby || l[0].Router != "192.0.2.11" {
			t.Errorf("%+v", l)
		}
		if len(s.claims) != 3*3 { // three addresses
			t.Errorf("%d announcements of an address", len(s.claims))
		}

		// A commit that changes something else, and a restart, move nothing.
		before := s.changes()
		a1.Configure(group(200, uplink...))
		time.Sleep(time.Minute)
		stop1()
		time.Sleep(2 * time.Second)
		a1, stop1 = daemon(t, h1, group(200, uplink...))
		time.Sleep(time.Minute)
		want("after a restart", 11)
		if got := s.changes(); got != before {
			t.Errorf("%d changes of addresses", got-before)
		}

		// Without the uplink, the other one is better.
		for _, what := range []string{"eth0", "route"} {
			set(h1, what, true)
			time.Sleep(6 * time.Second)
			want(what+" is gone", 12)
			if l := a1.Status(); l[0].Priority >= 100 || l[0].Configured != 200 || len(l[0].Missing) != 1 {
				t.Errorf("%+v", l[0])
			}
			set(h1, what, false)
			time.Sleep(6 * time.Second)
			want(what+" is back", 11)
		}

		// The cable of the network itself.
		set(h1, "eth1", true)
		time.Sleep(6 * time.Second)
		want("no cable", 12)
		if l := a1.Status(); l[0].State != Down || l[0].Reason != "the interface is down" {
			t.Errorf("%+v", l[0])
		}
		set(h1, "eth1", false)
		time.Sleep(6 * time.Second)
		want("the cable is back", 11)

		// BIRD does not answer for a while, on either side.
		before = s.changes()
		for _, h := range s.hosts {
			set(h, "bird", true)
			time.Sleep(30 * time.Second)
			set(h, "bird", false)
			time.Sleep(time.Second)
		}
		if got := s.changes(); got != before {
			t.Errorf("%d changes of addresses while BIRD is slow", got-before)
		}

		// Neither does it after a commit that tracks another route, nor after a restart of the
		// daemon. The interfaces cannot be read at first either.
		before = s.changes()
		set(h1, "birdc", true)
		a1.Configure(group(200, append(uplink[:2:2], Track{Route: netip.MustParsePrefix("10.0.0.0/8")})...))
		time.Sleep(8 * time.Second)
		set(h1, "birdc", false)
		time.Sleep(5 * time.Second)
		stop1()
		time.Sleep(time.Second)
		set(h1, "birdc", true)
		set(h1, "links", true)
		a1, stop1 = daemon(t, h1, group(200, uplink...))
		time.Sleep(900 * time.Millisecond)
		set(h1, "birdc", false)
		set(h1, "links", false)
		time.Sleep(20 * time.Second)
		if got := s.changes(); got != before {
			t.Errorf("%d changes of addresses while BIRD starts", got-before)
		}

		// Some packets are lost, so the other one takes the address for a moment. Hosts have to
		// hear again who has it.
		set(h2, "deaf", true)
		time.Sleep(4500 * time.Millisecond)
		want("h2 hears nothing", 11, 12)
		set(h2, "deaf", false)
		time.Sleep(5 * time.Second)
		want("h2 hears again", 11)
		s.mu.Lock()
		if last := s.claims[len(s.claims)-1]; last != h1.own[0].Addr() {
			t.Errorf("hosts believe that %v has the address", last)
		}
		s.mu.Unlock()

		// Before a reboot, nobody has to wait.
		a1.GiveUp()
		time.Sleep(time.Second)
		want("gave up", 12)
		time.Sleep(70 * time.Second)
		want("did not go away", 11)

		// A daemon that does not come back leaves no second router with the address.
		stop1()
		time.Sleep(13 * time.Second)
		want("a crash", 12)

		// Other addresses, and none.
		g := group(100)
		g[0].Addresses = []netip.Addr{netip.MustParseAddr("192.0.2.3")}
		a2.Configure(g)
		time.Sleep(time.Second)
		if s.holders(gateway4) != nil || s.holders(g[0].Addresses[0]) == nil {
			t.Error("the addresses have not changed")
		}
		a2.Configure(nil)
		time.Sleep(time.Second)
		s.mu.Lock()
		if len(h2.shared) > 0 || len(h2.hear) > 0 {
			t.Errorf("something is left: %v", h2.shared)
		}
		s.mu.Unlock()
		if l := a2.Status(); len(l) > 0 {
			t.Errorf("%+v", l)
		}
		a2.Configure(group(100))
		time.Sleep(5 * time.Second)
		want("again", 12)
	})
}

// TestDraining: a router in maintenance leaves the addresses to any other one that is ready, and
// keeps them while there is none.
func TestDraining(t *testing.T) {
	with := func(priority uint8, change func(*Group), track ...Track) []Group {
		l := group(priority, track...)
		for i := range l {
			change(&l[i])
		}
		return l
	}
	same := func(*Group) {}
	draining := func(g *Group) { g.Draining = true }
	uplink := Track{Interface: "eth0"}
	for _, x := range []struct {
		name         string
		other        []Group
		during, then int // who has the addresses, at the end of the maintenance and after it
	}{
		{"a lower priority", group(100), 12, 11},
		{"does not preempt", with(100, func(g *Group) { g.Preempt = false }), 12, 11},
		{"has no uplink", group(100, uplink), 11, 11},
		{"has no uplink and does not preempt", with(100, func(g *Group) { g.Preempt = false }, uplink), 11, 11},
		{"is worse, but works", group(100, Track{Interface: "eth0", Cost: 50}), 12, 11},
		{"is worse and does not preempt", with(100, func(g *Group) { g.Preempt = false }, Track{Interface: "eth0", Cost: 50}), 12, 11},
		{"waits for its routes", with(100, func(g *Group) { g.Delay = time.Hour }), 11, 11},
		{"has the priority 2", group(2), 11, 11},
		{"is in maintenance too", with(250, draining), 11, 11},
		{"nobody", nil, 11, 11},
	} {
		t.Run(x.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := &segment{}
				h1, h2 := s.host(11), s.host(12)
				h2.down["eth0"] = true
				a1, stop1 := daemon(t, h1, with(200, same))
				time.Sleep(10 * time.Second)
				_, stop2 := daemon(t, h2, x.other)
				defer stop2()
				time.Sleep(10 * time.Second)
				want := func(when string, holder int) {
					t.Helper()
					for _, a := range []netip.Addr{gateway4, gateway6} {
						if got := s.holders(a); !slices.Equal(got, []int{holder}) {
							t.Errorf("%s: %v has %v, want %d", when, got, a, holder)
						}
					}
				}
				want("before", 11)
				before := s.changes()
				a1.Configure(with(200, draining))
				for i := range 200 { // never without a router
					s.mu.Lock()
					h2.down["deaf"] = i >= 70 && i < 80 // it misses a message
					s.mu.Unlock()
					time.Sleep(100 * time.Millisecond)
					if len(s.holders(gateway4)) == 0 {
						t.Fatal("nobody has the address")
					}
				}
				want("draining", x.during)
				if x.during == 11 && s.changes() != before {
					t.Errorf("%d changes of addresses without a reason", s.changes()-before)
				}
				if l := a1.Status(); !l[0].Draining || l[0].Priority != 2 || l[0].Configured != 200 {
					t.Errorf("%+v", l[0])
				}
				stop1() // the daemon crashes, or the machine restarts
				if x.during == 12 {
					time.Sleep(time.Minute)
				}
				a1, stop1 = daemon(t, h1, with(200, draining))
				defer func() { stop1() }()
				time.Sleep(time.Minute)
				want("still draining after a restart", x.during)
				a1.Configure(with(200, same))
				time.Sleep(10 * time.Second)
				want("back in service", x.then)
				if l := a1.Status(); l[0].Draining || l[0].Priority != 200 {
					t.Errorf("%+v", l[0])
				}
			})
		})
	}
}

// TestReadyLate: a router that does not preempt takes over whenever it is ready.
func TestReadyLate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &segment{}
		h1, h2 := s.host(11), s.host(12)
		mine, other := group(200), group(100, Track{Interface: "eth0"})
		for i := range mine {
			mine[i].Draining, other[i].Preempt = true, false
		}
		_, stop1 := daemon(t, h1, mine)
		defer stop1()
		time.Sleep(10 * time.Second)
		h2.down["eth0"] = true
		_, stop2 := daemon(t, h2, other)
		defer stop2()
		time.Sleep(10 * time.Minute)
		if got := s.holders(gateway4); !slices.Equal(got, []int{11}) {
			t.Errorf("%v has the address, but the other router is not ready", got)
		}
		s.mu.Lock()
		h2.down["eth0"] = false
		s.mu.Unlock()
		time.Sleep(6 * time.Second)
		if got := s.holders(gateway4); !slices.Equal(got, []int{12}) {
			t.Errorf("%v has the address, and the other router is ready", got)
		}
	})
}

// TestDrainingHelpsOut: a router in maintenance is better than none.
func TestDrainingHelpsOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &segment{}
		l := group(200)
		l[0].Draining, l[1].Draining = true, true
		_, stop1 := daemon(t, s.host(11), l)
		defer stop1()
		a, stop2 := daemon(t, s.host(12), group(100))
		defer stop2()
		time.Sleep(20 * time.Second)
		if got := s.holders(gateway4); !slices.Equal(got, []int{12}) {
			t.Errorf("%v has the address", got)
		}
		a.GiveUp()
		time.Sleep(3 * time.Second)
		if got := s.holders(gateway4); !slices.Equal(got, []int{11}) {
			t.Errorf("%v has the address, and the other router is gone", got)
		}
	})
}

// TestDeaf: who cannot hear the others does not take the address from them.
func TestDeaf(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &segment{}
		h := s.host(11)
		h.down["listen"] = true
		a, stop := daemon(t, h, group(200))
		time.Sleep(10 * time.Second)
		if l := a.Status(); s.holders(gateway4) != nil || l[0].State != Down || l[0].Reason != "cannot hear the other routers yet" {
			t.Errorf("%+v", l)
		}
		s.mu.Lock()
		delete(h.down, "listen")
		s.mu.Unlock()
		time.Sleep(6 * time.Minute)
		if s.holders(gateway4) == nil {
			t.Errorf("still deaf: %+v", a.Status())
		}
		stop()
	})
}

// TestNoAnswer: without BIRD, a router takes part, but others go first.
func TestNoAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &segment{}
		h := s.host(11)
		h.down["birdc"] = true
		a, stop := daemon(t, h, group(200, Track{Route: netip.MustParsePrefix("0.0.0.0/0")}))
		time.Sleep(15 * time.Second)
		if l := a.Status(); l[0].State != Active || l[0].Priority != 1 || len(l[0].Missing) != 1 {
			t.Errorf("%+v", l)
		}
		stop()
	})
}

// TestPartRestarts: if only this part of the daemon starts again, it goes on.
func TestPartRestarts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &segment{}
		h := s.host(11)
		a, stop := daemon(t, h, group(200))
		time.Sleep(10 * time.Second)
		stop()
		ctx, stop := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { a.Run(ctx); close(done) }()
		time.Sleep(10 * time.Second)
		if l := a.Status(); l[0].State != Active || l[0].Changes != 2 {
			t.Errorf("%+v", l)
		}
		stop()
		<-done
	})
}

// TestStall: a router that stood still is active again, and hosts have to hear about it.
func TestStall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &segment{}
		h1, h2 := s.host(11), s.host(12)
		a, stop := daemon(t, h1, group(200))
		_, stop2 := daemon(t, h2, group(100))
		defer stop2()
		time.Sleep(10 * time.Second)
		for _, stall := range []time.Duration{5 * time.Second, 20 * time.Second} {
			stop()
			time.Sleep(stall)
			if got := s.holders(gateway4); !slices.Contains(got, 12) {
				t.Errorf("nobody has taken over after %v: %v", stall, got)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { a.Run(ctx); close(done) }()
			stop = func() { cancel(); <-done }
			time.Sleep(5 * time.Second)
			s.mu.Lock()
			last := s.claims[len(s.claims)-1]
			s.mu.Unlock()
			if got := s.holders(gateway4); !slices.Equal(got, []int{11}) || last != h1.own[0].Addr() {
				t.Errorf("after %v: %v has the address, hosts believe %v", stall, got, last)
			}
		}
		// Now and then it says so again, in case its clock has stood still as well.
		s.mu.Lock()
		before := len(s.claims)
		s.mu.Unlock()
		time.Sleep(10 * time.Minute)
		s.mu.Lock()
		if n := len(s.claims) - before; n < 9*3 || n > 11*3 { // three addresses
			t.Errorf("%d reminders in 10 minutes", n)
		}
		s.mu.Unlock()
		stop()
	})
}

// TestDeafStandby: who waits must not take the address because its listener has failed.
func TestDeafStandby(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &segment{}
		h1, h2 := s.host(11), s.host(12)
		fast := func(priority uint8) []Group {
			l := group(priority)
			for i := range l {
				l[i].Interval = 100 * time.Millisecond
			}
			return l
		}
		_, stop1 := daemon(t, h1, fast(200))
		defer stop1()
		a, stop2 := daemon(t, h2, fast(100))
		time.Sleep(10 * time.Second)
		stop2() // together with its listeners
		s.mu.Lock()
		h2.down["listen"] = true
		before := h2.changes
		s.mu.Unlock()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { a.Run(ctx); close(done) }()
		time.Sleep(5 * time.Second)
		s.mu.Lock()
		if h2.changes != before {
			t.Error("it has taken the address")
		}
		s.mu.Unlock()
		cancel()
		<-done
	})
}

// TestHostility: whoever makes the state change all the time does not fill the log.
func TestHostility(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &segment{}
		h, stranger := s.host(11), s.host(66)
		log := &lines{}
		a := New(slog.New(slog.NewTextHandler(log, nil)), &supervise.Supervisor{}, h)
		a.Configure(group(200)[:1])
		ctx, stop := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { a.Run(ctx); close(done) }()
		time.Sleep(5 * time.Second)
		for i := range 3000 {
			from := netip.AddrFrom4([4]byte{192, 0, 2, byte(60 + i%5)})
			_ = stranger.Send(0, packet(from, advertisement{id: 10, priority: 255, interval: 10 * time.Millisecond, addresses: []netip.Addr{from}}.bytes(from)))
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(10 * time.Second)
		stop()
		<-done
		if log.n > 2*maxLogs+5 || log.n < 3 {
			t.Errorf("%d messages in a minute", log.n)
		}
		if l := a.Status(); l[0].State != Active {
			t.Errorf("%+v", l)
		}
	})
}

type lines struct{ n int }

func (l *lines) Write(b []byte) (int, error) { l.n++; return len(b), nil }

// TestSecondGroup: a router speaks from its own address, not from that of another group.
func TestSecondGroup(t *testing.T) {
	s := &segment{}
	h := s.host(11)
	if err := h.SetAddress(0, gateway6, time.Minute); err != nil {
		t.Fatal(err)
	}
	if got := h.link("eth1").local([]netip.Addr{netip.MustParseAddr("fe80::2")}); got != h.own[1].Addr() {
		t.Errorf("speaks from %v", got)
	}
}

// TestFrames: what we send is what we understand.
func TestFrames(t *testing.T) {
	for _, from := range []netip.Addr{netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("fe80::11")} {
		p := packet(from, []byte("content"))
		got, b, err := content(append(p.payload, 0, 0), from.Is6()) // short frames are filled up
		if err != nil || got != from || string(b) != "content" {
			t.Errorf("%v %q %v", got, b, err)
		}
		at := map[bool]int{false: 8, true: 7}[from.Is6()]
		p.payload[at]-- // passed a router
		if _, _, err := content(p.payload, from.Is6()); err == nil {
			t.Error("accepted from another network")
		}
	}
	// The checksum of a whole message with its pseudo header is 0xffff.
	b := claim(gateway6, net.HardwareAddr{2, 0, 0, 0, 0, 1}).payload
	if s := sum(b[40:], uint32(sum(b[8:40], uint32(len(b)-40)+icmpv6))); s != 0xffff {
		t.Errorf("checksum %x", s)
	}
}

func FuzzContent(f *testing.F) {
	f.Add(packet(netip.MustParseAddr("192.0.2.11"), []byte("x")).payload, false)
	f.Add(packet(netip.MustParseAddr("fe80::11"), []byte("x")).payload, true)
	f.Fuzz(func(t *testing.T, b []byte, v6 bool) {
		fuzz.Limit(t)
		if from, p, err := content(b, v6); err == nil {
			_, _ = parse(p, from)
		}
	})
}
