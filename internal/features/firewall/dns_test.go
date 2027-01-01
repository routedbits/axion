package firewall

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/testutil"
)

// TestTrackedQuestions sends questions, and looks which of them the kernel makes a
// connection of: none to a server here, wherever its address is, but all to others. Servers
// in routing instances are not possible in containers, so those are tested in a virtual
// machine.
func TestTrackedQuestions(t *testing.T) {
	testutil.RequireNamespace(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := netif.Kernel{}
	if err := k.CreateInstance("red83"); errors.Is(err, unix.EOPNOTSUPP) {
		t.Skip("this kernel has no VRF module loaded")
	} else {
		check(err)
	}
	defer func() { check(k.Delete("vrf-red83")) }()
	for _, x := range [][2]string{{"eth83", "eth84"}, {"eth85", "eth86"}} {
		a := netlink.NewLinkAttrs()
		a.Name = x[0]
		check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: a, PeerName: x[1]}))
		defer func() { check(k.Delete(x[0])) }()
		check(k.SetUp(x[1], true))
	}
	check(k.SetInstance("eth85", "red83"))
	for _, name := range []string{"dum83", "dns-ns1"} {
		check(k.Create(name, netif.Dummy))
		defer func() { check(k.Delete(name)) }()
	}
	for name, addresses := range map[string][]string{
		"eth83": {"10.83.0.1/24", "2001:db8:83::1/64"}, "eth85": {"10.85.0.1/24", "2001:db8:85::1/64"},
		"dum83": {"10.83.1.1/32", "2001:db8:83:1::1/128"}, "dns-ns1": {"192.0.2.83/32", "2001:db8:53::83/128"},
	} {
		check(k.SetUp(name, true))
		l, err := netlink.LinkByName(name)
		check(err)
		for _, a := range addresses {
			x, err := netlink.ParseAddr(a)
			check(err)
			x.Flags = unix.IFA_F_NODAD
			check(netlink.AddrAdd(l, x))
		}
	}
	f := New(nft.Exec)
	ctx := context.Background()
	check(f.Apply(ctx, parse(t, `interfaces { eth83; eth85; }
routing-instances { red83 { interface eth85; } }
dns {
  server ns1 { address [ 10.83.0.1 2001:db8:83::1 10.83.1.1 2001:db8:83:1::1 ]; service-address [ 192.0.2.83 2001:db8:53::83 ]; zone example.net; }
  server empty { service-address [ 192.0.2.84 2001:db8:53::84 ]; zone example.net; }
}
firewall { forward F; filter F { term a { from { state established; } then accept; } term b { then accept; } } }`)))
	defer func() { check(f.Apply(ctx, parse(t, ""))) }()

	counter := &nft.Table{Name: "inet test83", Run: nft.Exec}
	defer func() {
		_, err := nft.Exec(ctx, "", "delete", "table", "inet", "test83")
		check(err)
	}()
	const packets = 5
	for i, tt := range []struct {
		what, cable, v4, v6 string
		untracked           int
	}{
		{"address of the interface", "eth84", "10.83.0.1", "2001:db8:83::1", packets},
		{"address of another interface", "eth84", "10.83.1.1", "2001:db8:83:1::1", packets},
		{"service address", "eth84", "192.0.2.83", "2001:db8:53::83", packets},
		{"service address that is not in place", "eth84", "192.0.2.84", "2001:db8:53::84", 0},
		{"the same address in another instance", "eth86", "192.0.2.83", "2001:db8:53::83", 0},
	} {
		for j, to := range []string{tt.v4, tt.v6} {
			match := map[bool]string{true: "ip", false: "ip6"}[j == 0] + " daddr " + to + " udp dport 53"
			in := map[string]string{"eth84": "eth83", "eth86": "eth85"}[tt.cable]
			check(counter.Load(ctx, fmt.Sprintf("\tcounter untracked {}\n\tcounter tracked {}\n\tchain c {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n\t\tiifname %s %s ct state untracked counter name untracked accept\n\t\tiifname %s %s counter name tracked\n\t}\n", in, match, in, match)))
			out, err := net.InterfaceByName(tt.cable)
			check(err)
			into, err := net.InterfaceByName(in)
			check(err)
			s, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
			check(err)
			for n := range packets {
				from := []string{"10.83.0.9", "2001:db8:83::9"}[j]
				b := testutil.Frame(into.HardwareAddr, netip.AddrPortFrom(netip.MustParseAddr(from), uint16(20000+100*i+n)), netip.AddrPortFrom(netip.MustParseAddr(to), 53), make([]byte, 12))
				check(unix.Sendto(s, b, 0, &unix.SockaddrLinklayer{Ifindex: out.Index}))
			}
			check(unix.Close(s))
			time.Sleep(20 * time.Millisecond)
			got := map[string]uint64{}
			l, err := counter.Counters(ctx)
			check(err)
			for _, c := range l {
				got[c.Name] = c.Packets
			}
			t.Logf("%s, %s: %v", tt.what, to, got)
			if got["untracked"] != uint64(tt.untracked) || got["tracked"] != uint64(packets-tt.untracked) {
				t.Errorf("%s, %s: of %d questions, %d should be untracked: %v", tt.what, to, packets, tt.untracked, got)
			}
		}
	}
}
