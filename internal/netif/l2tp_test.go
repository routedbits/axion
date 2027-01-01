package netif

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
)

// TestL2TP sends packets through sessions between two instances, in which the ends of a
// cable are. It would load modules into the kernel of the machine, so it only runs if they
// are there; test/e2e has them.
func TestL2TP(t *testing.T) {
	k := requireNamespace(t)
	if _, err := os.Stat("/sys/module/l2tp_eth"); err != nil {
		t.Skip("the modules for L2TP are not loaded")
	}
	instances := []string{"lend1", "lend2", "lin1", "lin2"} // the latter for the traffic inside
	for _, n := range instances {
		must(t, k.CreateInstance(n))
	}
	defer func() {
		for _, n := range instances[1:] {
			must(t, k.Delete("vrf-"+n))
		}
	}()
	a := netlink.NewLinkAttrs()
	a.Name = "veth-l1"
	must(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: a, PeerName: "veth-l2"}))
	defer func() { must(t, k.Delete("veth-l1")) }()
	address := func(name, instance string, prefixes ...string) {
		t.Helper()
		must(t, k.SetInstance(name, instance))
		must(t, k.SetUp(name, true))
		for _, p := range prefixes {
			must(t, k.AddAddress(name, netip.MustParsePrefix(p)))
		}
	}
	address("veth-l1", "lend1", "10.86.0.1/24", "2001:db8:86::1/64")
	address("veth-l2", "lend2", "10.86.0.2/24", "2001:db8:86::2/64")

	// pair returns both ends of a session. The address of the far end has no route yet.
	pair := func(encapsulation string, v6 bool, tunnel, session uint32) (one, two L2TPSession) {
		near, far := "10.86.0.1", "10.86.0.2"
		if v6 {
			near, far = "2001:db8:86::1", "2001:db8:86::2"
		}
		one = L2TPSession{L2TPTunnel: L2TPTunnel{Encapsulation: encapsulation, Local: netip.MustParseAddr(near), Remote: netip.MustParseAddr(far), Instance: "lend1", ID: tunnel, RemoteID: tunnel + 1}, SessionID: session, RemoteSessionID: session + 1}
		if encapsulation == OverUDP {
			one.LocalPort, one.RemotePort = 1701, 1702
		}
		two = one
		two.Local, two.Remote, two.LocalPort, two.RemotePort, two.Instance, two.ID, two.RemoteID = one.Remote, one.Local, one.RemotePort, one.LocalPort, "lend2", one.RemoteID, one.ID
		two.SessionID, two.RemoteSessionID = one.RemoteSessionID, one.SessionID
		return one, two
	}
	inside := func(one, two string, network int) {
		t.Helper()
		for i, n := range []string{one, two} {
			address(n, instances[2+i], fmt.Sprintf("10.87.%d.%d/24", network, i+1), fmt.Sprintf("2001:db8:%d::%d/64", network, i+1))
		}
	}
	reaches := func(what string, network, size int) {
		t.Helper()
		for _, to := range []string{fmt.Sprintf("10.87.%d.2", network), fmt.Sprintf("2001:db8:%d::2", network)} {
			if err := echo("vrf-lin1", "vrf-lin2", to, size); err != nil {
				t.Errorf("%s: %s with %d bytes: %v", what, to, size, err)
			}
		}
	}

	for n, tt := range []struct {
		encapsulation string
		v6, cookies   bool
	}{{OverIP, false, false}, {OverIP, true, true}, {OverUDP, false, true}, {OverUDP, true, false}} {
		what := fmt.Sprintf("%+v", tt)
		one, two := pair(tt.encapsulation, tt.v6, 1, 100)
		if tt.cookies {
			one.Cookie, one.RemoteCookie = "00112233", "0011223344556677"
			two.Cookie, two.RemoteCookie = one.RemoteCookie, one.Cookie
			one.Sublayer, two.Sublayer = true, true
		}
		must(t, k.CreateL2TP("l2tp81", one))
		must(t, k.CreateL2TP("l2tp82", two))
		if l := link(t, k, "l2tp81"); l == nil || l.Kind != L2TP || *l.L2TP != one {
			t.Errorf("%s: read back %+v", what, l)
		}
		must(t, k.SetMAC("l2tp81", one.MAC()))
		must(t, k.CreateVLAN("l2tp81.5", VLANTag{Parent: "l2tp81", ID: 5, Protocol: Dot1Q}))
		must(t, k.CreateVLAN("l2tp82.5", VLANTag{Parent: "l2tp82", ID: 5, Protocol: Dot1Q}))
		inside("l2tp81", "l2tp82", 10*n+10)
		inside("l2tp81.5", "l2tp82.5", 10*n+11)
		reaches(what, 10*n+10, 1200)
		reaches(what+" VLAN", 10*n+11, 1200)
		// Larger than what fits: it travels in two parts.
		must(t, k.SetMTU("l2tp81", 1500))
		must(t, k.SetMTU("l2tp82", 1500))
		reaches(what, 10*n+10, 1450)

		// A second session of the same tunnel comes and goes, with another cookie.
		three, four := one, two
		three.SessionID, three.RemoteSessionID, four.SessionID, four.RemoteSessionID = 200, 201, 201, 200
		three.Cookie, four.RemoteCookie = "aabbccdd", "aabbccdd"
		must(t, k.CreateL2TP("l2tp83", three))
		must(t, k.CreateL2TP("l2tp84", four))
		inside("l2tp83", "l2tp84", 10*n+12)
		reaches(what+" second session", 10*n+12, 1200)
		must(t, k.Delete("l2tp83"))
		must(t, k.Delete("l2tp84"))
		reaches(what+" first session", 10*n+10, 1200)

		must(t, k.Delete("l2tp81"))
		must(t, k.Delete("l2tp82"))
		if len(l2tp.sessions) > 0 || len(l2tp.tunnels) > 0 {
			t.Errorf("%s: left behind: %+v", what, l2tp.tunnels)
		}
	}
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rules, err := netlink.RuleList(family)
		must(t, err)
		for _, r := range rules {
			if r.Mark == connectMark {
				t.Errorf("a rule is left: %v", r)
			}
		}
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: connectTable}, netlink.RT_FILTER_TABLE)
		if err == nil && len(routes) > 0 {
			t.Errorf("routes are left: %v", routes)
		}
	}

	// No route to the other end yet: the session exists, and works as soon as there is one.
	one, two := pair(OverIP, false, 1, 100)
	one.Remote, two.Local = netip.MustParseAddr("10.88.0.2"), netip.MustParseAddr("10.88.0.2")
	must(t, k.AddAddress("veth-l2", netip.MustParsePrefix("10.88.0.2/32")))
	must(t, k.CreateL2TP("l2tp81", one))
	must(t, k.CreateL2TP("l2tp82", two))
	inside("l2tp81", "l2tp82", 60)
	v, err := netlink.LinkByName("veth-l1")
	must(t, err)
	to := toIPNet(netip.MustParsePrefix("10.88.0.2/32"))
	must(t, netlink.RouteAdd(&netlink.Route{LinkIndex: v.Attrs().Index, Dst: &to, Gw: netip.MustParseAddr("10.86.0.2").AsSlice(), Table: tableOf(t, "vrf-lend1")}))
	reaches("route comes later", 60, 1200)

	// The name is in use, the instance is gone, the address is wrong.
	must(t, k.CreateL2TP("l2tp81", one)) // starts again
	must(t, k.Delete("vrf-lend1"))
	if l := link(t, k, "l2tp81"); l == nil || l.L2TP.Instance != "?" {
		t.Errorf("the instance is gone: %+v", l)
	}
	must(t, k.Delete("l2tp81"))
	must(t, k.Delete("l2tp82"))
	if err := k.CreateL2TP("l2tp81", one); err == nil || !strings.Contains(err.Error(), "routing instance lend1") {
		t.Errorf("missing instance: %v", err)
	}
	if err := k.CreateL2TP("eth81", two); err == nil {
		t.Error("created an interface with another name")
	}
	if err := k.Delete("l2tp81"); err == nil {
		t.Error("deleted nothing")
	}
}

func tableOf(t *testing.T, device string) int {
	t.Helper()
	l, err := netlink.LinkByName(device)
	must(t, err)
	return int(l.(*netlink.Vrf).Table)
}
