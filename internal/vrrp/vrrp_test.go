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

func (h *host) Link(name string) (*Link, error) {
	h.net.mu.Lock()
	defer h.net.mu.Unlock()
	l := &Link{Index: int(name[3]-'0') + 1, MAC: h.mac, Running: !h.down[name]}
	if name != "eth1" {
		return l, nil
	}
	for _, p := range h.own {
		l.Addresses = append(l.Addresses, Address{Prefix: p})
	}
	for a, until := range h.shared {
		if time.Now().Before(until) {
			l.Addresses = append(l.Addresses, Address{netip.PrefixFrom(a, a.BitLen()), true})
		}
	}
	return l, nil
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
		if f := o.hear[v6]; o != h && !o.down["eth1"] && f != nil {
			f(from, b)
		}
	}
	return nil
}

func (h *host) Listen(ctx context.Context, _ int, v6 bool, hear func(netip.Addr, []byte)) error {
	h.net.mu.Lock()
	h.hear[v6] = hear
	h.net.mu.Unlock()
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
		defer h.net.mu.Unlock()
		return !h.down["route"], nil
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
		before := h1.changes + h2.changes
		a1.Configure(group(200, uplink...))
		time.Sleep(time.Minute)
		stop1()
		time.Sleep(2 * time.Second)
		a1, stop1 = daemon(t, h1, group(200, uplink...))
		time.Sleep(time.Minute)
		want("after a restart", 11)
		if got := h1.changes + h2.changes; got != before {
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
	f.Fuzz(func(_ *testing.T, b []byte, v6 bool) {
		if from, p, err := content(b, v6); err == nil {
			_, _ = parse(p, from)
		}
	})
}
