package netif

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/dhcp"
	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/internal/vrf"
)

// TestMain lets the test program be what the DHCP clients start.
func TestMain(m *testing.M) {
	if done, err := dhcp.Report(os.Args, os.Environ()); done {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// cable connects two cards of this machine.
func cable(t *testing.T, a, b string) {
	t.Helper()
	attrs := netlink.NewLinkAttrs()
	attrs.Name = a
	must(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: b}))
	t.Cleanup(func() { _ = Kernel{}.Delete(a) })
	must(t, Kernel{}.SetUp(a, true))
	must(t, Kernel{}.SetUp(b, true))
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for range 200 {
		if f() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

// defaultRoute returns the gateway that was learned, or "".
func defaultRoute(t *testing.T, family, table, protocol int) string {
	t.Helper()
	routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: table, Protocol: netlink.RouteProtocol(protocol)}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
	must(t, err)
	for _, r := range routes {
		if r.Dst == nil || toPrefix(*r.Dst).Bits() == 0 {
			return r.Gw.String()
		}
	}
	return ""
}

// TestRealDHCP uses the client of BusyBox and its server.
func TestRealDHCP(t *testing.T) {
	k := requireNamespace(t)
	cable(t, "veth-c", "veth-s")
	must(t, k.CreateInstance("dhcp"))
	t.Cleanup(func() { _ = k.Delete("vrf-dhcp") })
	must(t, k.SetInstance("veth-c", "dhcp"))
	must(t, k.AddAddress("veth-s", netip.MustParsePrefix("10.66.0.1/24")))
	dir := t.TempDir()
	conf := filepath.Join(dir, "udhcpd.conf")
	must(t, os.WriteFile(filepath.Join(dir, "leases"), nil, 0o600))
	must(t, os.WriteFile(conf, []byte("start 10.66.0.10\nend 10.66.0.10\ninterface veth-s\nlease_file "+dir+"/leases\noption subnet 255.255.255.255\noption router 10.66.0.1\noption dns 10.66.0.53\noption lease 120\n"), 0o600))
	server := exec.Command("udhcpd", "-f", conf)
	must(t, server.Start())
	t.Cleanup(func() { _ = server.Process.Kill(); _ = server.Wait() })

	m := &dhcp.Manager{Net: k, Socket: filepath.Join(dir, "s"), Log: slog.New(slog.DiscardHandler)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = m.Run(ctx) }()
	eventually(t, "socket", func() bool { _, err := os.Stat(m.Socket); return err == nil })
	// Left over from before.
	must(t, k.SetLease(dhcp.Lease{Interface: "veth-c", Instance: "dhcp", Address: netip.MustParsePrefix("10.66.0.99/24"), Expires: time.Now().Add(time.Hour)}))
	must(t, m.Set([]dhcp.Client{{Interface: "veth-c", Instance: "dhcp"}}))
	defer func() { _ = m.Set(nil) }()
	eventually(t, "lease", func() bool { return len(m.Leases()) == 1 })

	want := []netip.Prefix{netip.MustParsePrefix("10.66.0.10/32")}
	if l := link(t, k, "veth-c"); !slices.Equal(l.Dynamic, want) {
		t.Errorf("addresses %v, want %v", l.Dynamic, want)
	}
	// The gateway is outside of the network, which is usual at providers.
	if gw := defaultRoute(t, netlink.FAMILY_V4, vrf.Table("dhcp"), RouteDHCP); gw != "10.66.0.1" {
		t.Errorf("gateway %q", gw)
	}
	if got := m.DNS("dhcp"); !slices.Equal(got, []string{"10.66.0.53"}) {
		t.Errorf("name servers %v", got)
	}
	must(t, m.Set(nil))
	if l := link(t, k, "veth-c"); len(l.Dynamic) != 0 {
		t.Errorf("addresses %v after the end", l.Dynamic)
	}
	if gw := defaultRoute(t, netlink.FAMILY_V4, vrf.Table("dhcp"), RouteDHCP); gw != "" {
		t.Errorf("the route is still there")
	}
}

// advertise sends what an IPv6 router sends, for 2001:db8:66::/64.
func advertise(t *testing.T, name string) {
	t.Helper()
	ifi, err := net.InterfaceByName(name)
	must(t, err)
	c, err := icmp.ListenPacket("ip6:ipv6-icmp", "::")
	must(t, err)
	defer func() { _ = c.Close() }()
	b := []byte{64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0} // hop limit, lifetime of the route
	b = append(b, 3, 4, 64, 0xc0)                          // prefix: on the link, for addresses
	b = binary.BigEndian.AppendUint32(b, 3600)
	b = binary.BigEndian.AppendUint32(b, 1800)
	b = append(b, 0, 0, 0, 0)
	b = append(b, netip.MustParseAddr("2001:db8:66::").AsSlice()...)
	m, err := (&icmp.Message{Type: ipv6.ICMPTypeRouterAdvertisement, Body: &icmp.RawBody{Data: b}}).Marshal(nil)
	must(t, err)
	_, _ = c.IPv6PacketConn().WriteTo(m, &ipv6.ControlMessage{HopLimit: 255, IfIndex: ifi.Index}, &net.IPAddr{IP: net.ParseIP("ff02::1"), Zone: name}) // not before its address is ready
}

func TestRouterAdvertisements(t *testing.T) {
	k := requireNamespace(t)
	cable(t, "veth-c", "veth-s")
	if err := k.SetAdvertised("veth-c", true, true); err != nil {
		t.Skipf("the kernel settings are read-only here: %v", err)
	}
	learned := func() []netip.Prefix {
		p, err := k.Dynamic("veth-c")
		must(t, err)
		return p
	}
	eventually(t, "address", func() bool { advertise(t, "veth-s"); return len(learned()) == 1 })
	if a := learned()[0]; !netip.MustParsePrefix("2001:db8:66::/64").Contains(a.Addr()) || a.Bits() != 64 {
		t.Errorf("address %v", a)
	}
	if gw := defaultRoute(t, netlink.FAMILY_V6, unix.RT_TABLE_MAIN, RouteRA); gw == "" {
		t.Error("no default route")
	}
	must(t, k.SetAdvertised("veth-c", false, false))
	if gw := defaultRoute(t, netlink.FAMILY_V6, unix.RT_TABLE_MAIN, RouteRA); gw != "" {
		t.Errorf("default route by %s is still there", gw)
	}
	must(t, k.SetAdvertised("veth-c", false, false)) // changes nothing
}

// A DHCP server decides neither about addresses that are configured nor about
// networks that BGP or somebody else has a route to.
func TestLeaseGivesWay(t *testing.T) {
	k := requireNamespace(t)
	cable(t, "veth-c", "veth-s")
	must(t, k.Create("up0", Dummy))
	t.Cleanup(func() { _ = k.Delete("up0") })
	must(t, k.AddAddress("up0", netip.MustParsePrefix("172.16.0.1/24")))
	must(t, k.SetUp("up0", true))
	up, err := netlink.LinkByName("up0")
	must(t, err)
	network := toIPNet(netip.MustParsePrefix("10.0.5.0/24"))
	must(t, netlink.RouteAdd(&netlink.Route{Dst: &network, Gw: net.ParseIP("172.16.0.2"), LinkIndex: up.Attrs().Index, Priority: 32, Protocol: unix.RTPROT_BIRD}))
	lease := func(address string) dhcp.Lease {
		return dhcp.Lease{Interface: "veth-c", Address: netip.MustParsePrefix(address), Expires: time.Now().Add(time.Hour)}
	}
	over := func(address string) string {
		routes, err := netlink.RouteGet(net.ParseIP(address))
		must(t, err)
		l, err := netlink.LinkByIndex(routes[0].LinkIndex)
		must(t, err)
		return l.Attrs().Name
	}
	must(t, k.SetLease(lease("10.0.5.77/24")))
	if got := over("10.0.5.9"); got != "up0" {
		t.Errorf("the network of the lease goes to %s", got)
	}
	must(t, k.SetLease(lease("10.0.6.77/24")))
	if got := over("10.0.6.9"); got != "veth-c" {
		t.Errorf("a network that nobody else has goes to %s", got)
	}

	static := netip.MustParsePrefix("192.0.2.10/24")
	must(t, k.AddAddress("veth-c", static))
	if err := k.SetLease(lease(static.String())); err == nil {
		t.Error("a static address was leased")
	}
	if l := link(t, k, "veth-c"); slices.Contains(l.Dynamic, static) || !slices.Contains(l.Addresses, static) {
		t.Errorf("addresses %v, dynamic %v", l.Addresses, l.Dynamic)
	}
}

func TestDemoteDefaultRoutes(t *testing.T) {
	testutil.RequireNamespace(t)
	cable(t, "eth71", "eth72")
	must(t, Kernel{}.AddAddress("eth71", netip.MustParsePrefix("10.71.0.1/24")))
	must(t, Kernel{}.AddAddress("eth71", netip.MustParsePrefix("2001:db8:71::1/64")))
	ip := func(args ...string) string {
		b, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ip %v: %v %s", args, err, b)
		}
		return string(b)
	}
	ip("route", "replace", "default", "via", "10.71.0.2", "dev", "eth71")
	ip("-6", "route", "replace", "default", "via", "2001:db8:71::2", "dev", "eth71")
	for range 2 { // it may be done again
		must(t, DemoteDefaultRoutes())
		for _, f := range []string{"-4", "-6"} {
			if out := ip(f, "route", "show", "default"); strings.Count(out, "default") != 1 || !strings.Contains(out, "metric 65536") {
				t.Errorf("%s: %s", f, out)
			}
		}
	}
	want := []DefaultRoute{{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParseAddr("10.71.0.2"), "eth71"}, {netip.MustParsePrefix("::/0"), netip.MustParseAddr("2001:db8:71::2"), "eth71"}}
	if got := LastResorts(); !slices.Equal(got, want) {
		t.Errorf("last resorts: %v", got)
	}
	ip("route", "add", "default", "via", "10.71.0.3", "dev", "eth71", "metric", "32")
	if got := LastResorts(); !slices.Equal(got, want[1:]) {
		t.Errorf("last resorts beside a route of our own: %v", got)
	}
	if out := ip("route", "get", "192.0.2.1"); !strings.Contains(out, "via 10.71.0.3") {
		t.Errorf("the kernel uses %s", out)
	}
	ip("route", "replace", "default", "via", "10.71.0.3", "dev", "eth71", "metric", "32", "proto", "bird")
	ip("route", "add", "default", "via", "10.71.0.4", "dev", "eth71") // plugged into another network
	must(t, DemoteDefaultRoutes())
	if out := ip("route", "show", "default"); !strings.Contains(out, "via 10.71.0.3 dev eth71  metric 32") || !strings.Contains(out, "via 10.71.0.4 dev eth71  metric 65536") {
		t.Errorf("after another network: %s", out)
	}
	ip("route", "del", "default", "metric", "32")
	ip("route", "del", "default")
	ip("-6", "route", "del", "default")
}
