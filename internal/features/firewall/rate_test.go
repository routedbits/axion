package firewall

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/testutil"
)

// TestMaximumRate sends far more than a term allows, with both families.
func TestMaximumRate(t *testing.T) {
	testutil.RequireNamespace(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := netif.Kernel{}
	check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth38"}, PeerName: "eth39"}))
	t.Cleanup(func() { _ = k.Delete("eth38") })
	check(k.SetUp("eth39", true))
	check(k.SetUp("eth38", true))
	check(k.AddAddress("eth38", netip.MustParsePrefix("10.9.38.1/24")))
	check(netlink.AddrAdd(must1(netlink.LinkByName("eth38")), &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("2001:db8:38::1"), Mask: net.CIDRMask(64, 128)}, Flags: 0x02})) // nodad
	var conns []net.Conn
	for _, a := range []string{"10.9.38.2", "2001:db8:38::2"} {
		check(netlink.NeighAdd(&netlink.Neigh{LinkIndex: must1(netlink.LinkByName("eth38")).Attrs().Index, State: netlink.NUD_PERMANENT, IP: net.ParseIP(a), HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 2}}))
		c, err := net.Dial("udp", net.JoinHostPort(a, "7"))
		check(err)
		defer func() { _ = c.Close() }()
		conns = append(conns, c)
	}
	f := New(nft.Exec)
	check(f.Apply(t.Context(), parse(t, `firewall { output OUT; filter OUT { default-action accept;
  term slow { from { protocol udp; destination-port 7; } then { maximum-rate 16m; accept; } } } }`)))
	t.Cleanup(func() { _ = New(nft.Exec).Apply(t.Context(), parse(t, "")) })

	start, sent := time.Now(), 0
	for time.Since(start) < time.Second {
		for _, c := range conns {
			_, _ = c.Write(make([]byte, 1200)) // the filter tells when it drops
			sent++
		}
	}
	took := time.Since(start).Seconds()
	l, err := f.Filters(t.Context())
	check(err)
	slow := l[len(l)-1].Terms[0]
	most := uint64(2e6*(1+took)) + burst + 1300
	if slow.Bytes > most || slow.Bytes < most*8/10 {
		t.Errorf("%d bytes have passed in %.2f s, not %d", slow.Bytes, took, most)
	}
	if n := slow.Packets + slow.ExcessPackets; n != uint64(sent) || slow.ExcessBytes == 0 || slow.MaximumRate != 16e6 {
		t.Errorf("%d packets sent: %+v", sent, slow)
	}
}
