package vrrp

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/routedbits/axion/internal/testutil"
)

// TestKernel has two routers at the ends of a cable.
func TestKernel(t *testing.T) {
	testutil.RequireNamespace(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth86"}, PeerName: "eth87"}))
	ends := map[string]netlink.Link{}
	for name, a := range map[string]string{"eth86": "203.0.113.2/24", "eth87": "203.0.113.3/24"} {
		l, err := netlink.LinkByName(name)
		must(err)
		must(netlink.LinkSetUp(l))
		address, err := netlink.ParseAddr(a)
		must(err)
		must(netlink.AddrAdd(l, address))
		ends[name] = l
	}
	t.Cleanup(func() { _ = netlink.LinkDel(ends["eth86"]) })
	shared := map[bool][]netip.Addr{false: {netip.MustParseAddr("203.0.113.1")}, true: {netip.MustParseAddr("fe80::1"), netip.MustParseAddr("2001:db8:86::1")}}
	k := Kernel{}
	has := func(name string) bool {
		links, err := k.Links([]string{name})
		must(err)
		l := links[name]
		return l != nil && l.has(shared[false]) && l.has(shared[true])
	}
	eventually := func(what string, f func() bool) {
		t.Helper()
		for end := time.Now().Add(15 * time.Second); !f(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal(what)
			}
		}
	}
	groups := func(name string, priority uint8) (out []Group) {
		for _, v6 := range []bool{false, true} {
			out = append(out, Group{Interface: name, ID: 7, V6: v6, Addresses: shared[v6], Priority: priority, Interval: 100 * time.Millisecond, Preempt: true})
		}
		return out
	}
	start := func(name string, priority uint8) (*Agent, func()) {
		a := New(slog.New(slog.DiscardHandler), nil, k)
		a.Configure(groups(name, priority))
		stop := make(chan struct{})
		ctx, cancel := context.WithCancel(t.Context())
		go func() { a.Run(ctx); close(stop) }()
		return a, func() { cancel(); <-stop }
	}
	a, stopA := start("eth86", 200)
	eventually("a does not become active", func() bool { return has("eth86") })
	b, stopB := start("eth87", 100)
	defer stopB()
	eventually("b does not hear a", func() bool {
		l := b.Status()
		if len(l) < 2 {
			return false
		}
		from, err := netip.ParseAddr(l[1].Router)
		return err == nil && l[0].Router == "203.0.113.2" && from.IsLinkLocalUnicast() && from != shared[true][0]
	})
	time.Sleep(time.Second)
	if has("eth87") || !has("eth86") {
		t.Errorf("a: %+v\nb: %+v", a.Status(), b.Status())
	}

	// The router itself speaks from its own address.
	links, err := k.Links([]string{"eth86", "eth88"})
	must(err)
	if links["eth88"] != nil {
		t.Errorf("there is no eth88: %+v", links["eth88"])
	}
	l := links["eth86"]
	if !slices.ContainsFunc(l.Addresses, func(x Address) bool { return x.Addr() == shared[false][0] && x.Bits() == 32 && x.Temporary }) {
		t.Errorf("%+v", l.Addresses)
	}
	routes, err := netlink.RouteGet(netip.MustParseAddr("203.0.113.9").AsSlice())
	must(err)
	if src := routes[0].Src.String(); src != "203.0.113.2" && src != "203.0.113.3" {
		t.Errorf("packets come from %s", src)
	}

	must(netlink.LinkSetDown(ends["eth86"])) // for both ends, this is the cable
	eventually("nobody notices", func() bool { return a.Status()[0].State == Down && b.Status()[0].State == Down })
	must(netlink.LinkSetUp(ends["eth86"]))
	eventually("a is not active again", func() bool { return has("eth86") && !has("eth87") })

	// Like a crash: a does not say goodbye, and its addresses go away by themselves.
	stopA()
	eventually("b does not take over", func() bool { return has("eth87") })
	eventually("the addresses stay for ever", func() bool {
		l, err := k.Links([]string{"eth86"})
		return err == nil && !slices.ContainsFunc(l["eth86"].Addresses, func(x Address) bool { return slices.Contains(append(shared[true], shared[false]...), x.Addr()) })
	})
	b.Configure(nil)
	eventually("b keeps the addresses", func() bool { return !has("eth87") })

	if err := k.DeleteAddress(ends["eth86"].Attrs().Index, shared[false][0]); err != nil {
		t.Errorf("an address that is not there: %v", err)
	}
}
