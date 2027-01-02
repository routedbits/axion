package bird

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/testutil"
)

// TestScanWritesNothing: the regular comparison with the kernel leaves routes alone
// that have not changed, and repairs what is missing. BIRD needs our patch for that,
// see build/bird.
func TestScanWritesNothing(t *testing.T) {
	testutil.RequireNamespace(t)
	k := netif.Kernel{}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(k.CreateInstance("scan"))
	t.Cleanup(func() { _ = k.Delete("vrf-scan") })
	must(k.Create("scan0", netif.Dummy))
	t.Cleanup(func() { _ = k.Delete("scan0") })
	must(k.SetInstance("scan0", "scan"))
	must(k.AddAddress("scan0", netip.MustParsePrefix("10.97.0.1/24")))
	must(k.AddAddress("scan0", netip.MustParsePrefix("2001:db8:97::1/64")))
	must(k.SetUp("scan0", true))
	vrf, err := netlink.LinkByName("vrf-scan")
	must(err)
	table := int(vrf.(*netlink.Vrf).Table)
	link, err := netlink.LinkByName("scan0")
	must(err)
	// IPv6 addresses are of no use until the kernel knows that nobody else has them.
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		addresses, err := netlink.AddrList(link, netlink.FAMILY_V6)
		must(err)
		if !slices.ContainsFunc(addresses, func(a netlink.Addr) bool { return a.Flags&unix.IFA_F_TENTATIVE != 0 }) {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the IPv6 address does not become ready")
		}
	}

	// Recursive routes find their next hop as those of internal BGP sessions do.
	// The attributes differ, so that BIRD uses its memory in different ways.
	const recursive, others, paths = 2000, 500, 16
	const each = recursive + 4*others
	v4 := func(i int) string { return fmt.Sprintf("100.%d.%d.0/24", i/256, i%256) }
	v6 := func(i int) string { return fmt.Sprintf("2001:db8:%x::/48", 0x1000+i) }
	var s4, s6, equal strings.Builder
	for i := range recursive + 3*others {
		way4, way6 := "recursive 10.97.0.2", "recursive 2001:db8:97::2"
		switch (i - recursive + others) / others {
		case 1:
			way4, way6 = "blackhole", "blackhole"
		case 2:
			way4, way6 = "unreachable", "unreachable"
		case 3: // there is no way to them
			way4, way6 = "recursive 10.96.0.1", "recursive 2001:db8:96::1"
		}
		attributes := fmt.Sprintf("{ bgp_path = +empty+; %s bgp_med = %d; }", strings.Repeat(fmt.Sprintf("bgp_path.prepend(%d); bgp_community.add((%d,7)); ", 1000+i, i), i%9), i)
		fmt.Fprintf(&s4, "route %s %s %s;\n", v4(i), way4, attributes)
		fmt.Fprintf(&s6, "route %s %s %s;\n", v6(i), way6, attributes)
	}
	for p := range paths {
		var e4, e6 strings.Builder
		for i := recursive + 3*others; i < each; i++ {
			fmt.Fprintf(&e4, "route %s via 10.97.0.%d;\n", v4(i), 10+p)
			fmt.Fprintf(&e6, "route %s via 2001:db8:97::%d;\n", v6(i), 10+p)
		}
		fmt.Fprintf(&equal, "protocol static p4_%d { vrf \"vrf-scan\"; ipv4; %s }\nprotocol static p6_%[1]d { vrf \"vrf-scan\"; ipv6; %[3]s }\n", p, e4.String(), e6.String())
	}
	base := fmt.Sprintf(`router id 1.1.1.1; protocol device {}
protocol direct d { vrf "vrf-scan"; ipv4; ipv6; }
protocol kernel k4 { vrf "vrf-scan"; kernel table %d; scan time 2; merge paths on; ipv4 { import none; export where proto != "d"; }; }
protocol kernel k6 { vrf "vrf-scan"; kernel table %[1]d; scan time 2; merge paths on; ipv6 { import none; export where proto != "d"; }; }
`, table)
	d := start(t, base)
	// Not all at once: BIRD may miss the way to the next hop while it starts.
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		s, err := d.Summary(t.Context())
		ready := 0
		for _, table := range s.Tables {
			if table.Networks > 0 {
				ready++
			}
		}
		if ready == 2 {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("BIRD does not know its networks: %+v, %v", s, err)
		}
	}
	must(d.Configure(t.Context(), base+fmt.Sprintf(`protocol static s4 { vrf "vrf-scan"; ipv4; %s }
protocol static s6 { vrf "vrf-scan"; ipv6; %s }
`, s4.String(), s6.String())+equal.String()))

	routes := func() []netlink.Route {
		l, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Table: table, Protocol: unix.RTPROT_BIRD}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
		must(err)
		return l
	}
	complete := func() {
		t.Helper()
		for end := time.Now().Add(30 * time.Second); len(routes()) != 2*each; time.Sleep(100 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%d of %d routes are in the kernel", len(routes()), 2*each)
			}
		}
	}
	complete()
	time.Sleep(3 * time.Second) // BIRD may still catch up

	updates, done := make(chan netlink.RouteUpdate, 10*each), make(chan struct{})
	must(netlink.RouteSubscribe(updates, done))
	time.Sleep(5 * time.Second)
	for _, prefix := range []string{v4(0), v6(0)} {
		_, dst, err := net.ParseCIDR(prefix)
		must(err)
		must(netlink.RouteDel(&netlink.Route{Dst: dst, Table: table}))
	}
	complete()
	close(done)
	written := map[string]int{}
	for u := range updates {
		if u.Table == table && u.Protocol == unix.RTPROT_BIRD {
			written[u.Dst.String()]++
		}
	}
	for _, prefix := range []string{v4(0), v6(0)} {
		if written[prefix] < 2 {
			t.Errorf("%s was not removed and installed again", prefix)
		}
		delete(written, prefix)
	}
	if len(written) > 0 {
		t.Errorf("BIRD wrote %d routes again that had not changed, such as %s", len(written), slices.Sorted(maps.Keys(written))[0])
	}
}

// TestAnswersDuringScan: BIRD goes on with its work while it compares a large table with
// the kernel. It needs our patches for that, see build/bird.
func TestAnswersDuringScan(t *testing.T) {
	testutil.RequireNamespace(t)
	const routes, table = 100000, 9797
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "scan0"}}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(netlink.LinkAdd(link))
	t.Cleanup(func() { _ = netlink.LinkDel(link) })
	address, err := netlink.ParseAddr("10.79.0.1/24")
	check(err)
	check(netlink.AddrAdd(link, address))
	check(netlink.LinkSetUp(link))
	log := filepath.Join(t.TempDir(), "log")
	base := fmt.Sprintf("log %q { trace };\ndebug commands 2;\nrouter id 1.1.1.1;\nprotocol device {}\n", log)
	var static strings.Builder
	for i := range routes {
		hop := "blackhole"
		if i%100 == 0 {
			hop = fmt.Sprintf("via 10.79.0.%d", 2+i/100%200)
		}
		fmt.Fprintf(&static, "route 100.%d.%d.%d/32 %s;\n", i>>16, i>>8&255, i&255, hop)
	}
	d := start(t, base+fmt.Sprintf(`protocol kernel k { kernel table %d; scan time 1; debug { events }; ipv4 { export all; }; }
protocol static { ipv4; %s }
`, table, static.String()))
	installed := func() int {
		l, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return 0 // there is no such table yet
		}
		return len(l)
	}
	wait := func(want int) {
		t.Helper()
		for end := time.Now().Add(time.Minute); installed() != want; time.Sleep(100 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%d of %d routes are in the kernel", installed(), want)
			}
		}
	}
	wait(routes)

	// BIRD logs when a scan begins and ends, and each question.
	answered := func() bool {
		b, err := os.ReadFile(log)
		if err != nil {
			t.Fatal(err)
		}
		for _, scan := range strings.Split(string(b), "k: Scanning routing table")[1:] {
			if during, _, done := strings.Cut(scan, "k: Pruning table"); done && strings.Contains(during, "CLI: show") {
				return true
			}
		}
		return false
	}
	for end := time.Now().Add(20 * time.Second); !answered(); {
		if time.Now().After(end) {
			t.Fatal("BIRD answers nothing while it compares its routes with the kernel")
		}
		for asked := time.Now(); time.Since(asked) < time.Second; {
			if _, err := d.Summary(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Links may go down during a scan.
	for range 4 {
		check(netlink.LinkSetDown(link))
		wait(routes - routes/100)
		check(netlink.LinkSetUp(link))
		wait(routes)
	}

	// The protocol may end during a scan.
	if err := d.Configure(t.Context(), base); err != nil {
		t.Fatal(err)
	}
	wait(0)
}
