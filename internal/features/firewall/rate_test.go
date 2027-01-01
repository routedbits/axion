package firewall

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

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

// TestRateOfFragments: only the first fragment of a packet has ports, but all of them count.
func TestRateOfFragments(t *testing.T) {
	testutil.RequireNamespace(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := netif.Kernel{}
	check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth48"}, PeerName: "eth49"}))
	t.Cleanup(func() { _ = k.Delete("eth48") })
	check(k.SetUp("eth49", true))
	check(k.SetUp("eth48", true))
	check(k.AddAddress("eth48", netip.MustParsePrefix("10.9.48.1/24")))
	check(netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth58"}}))
	t.Cleanup(func() { _ = k.Delete("eth58") })
	check(k.SetUp("eth58", true))
	check(k.AddAddress("eth58", netip.MustParsePrefix("10.9.58.1/24")))
	if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err != nil || string(b) != "1\n" {
		t.Skip("the container does not forward packets")
	}
	f := New(nft.Exec)
	check(f.Apply(t.Context(), parse(t, `firewall { control-plane disable; forward F; filter F { default-action accept;
  term slow { from { protocol udp; destination-port 7; } then { maximum-rate 64k; accept; } } } }`)))
	t.Cleanup(func() { _ = New(nft.Exec).Apply(t.Context(), parse(t, "")) })

	s, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	check(err)
	defer func() { _ = unix.Close(s) }()
	fragment := func(id uint16, offset int, more bool) []byte {
		b := make([]byte, 14+20+1400)
		copy(b, must1(netlink.LinkByName("eth48")).Attrs().HardwareAddr)
		b[12] = 8 // IPv4
		ip := b[14:]
		ip[0], ip[8], ip[9] = 0x45, 64, unix.IPPROTO_UDP
		binary.BigEndian.PutUint16(ip[2:], 1420)
		binary.BigEndian.PutUint16(ip[4:], id)
		binary.BigEndian.PutUint16(ip[6:], uint16(offset/8))
		if more {
			ip[6] |= 0x20
		}
		copy(ip[12:], []byte{10, 9, 48, 2, 10, 9, 58, 2})
		sum := uint32(0)
		for i := 0; i < 20; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(ip[i:]))
		}
		binary.BigEndian.PutUint16(ip[10:], ^uint16(sum+sum>>16))
		if offset == 0 {
			binary.BigEndian.PutUint16(ip[22:], 7)
			binary.BigEndian.PutUint16(ip[24:], 2800)
		}
		return b
	}
	to := &unix.SockaddrLinklayer{Ifindex: must1(netlink.LinkByName("eth49")).Attrs().Index}
	for id := range uint16(200) {
		check(unix.Sendto(s, fragment(id, 0, true), 0, to))
		check(unix.Sendto(s, fragment(id, 1400, false), 0, to))
	}
	time.Sleep(100 * time.Millisecond)
	l, err := f.Filters(t.Context())
	check(err)
	slow, rest := l[len(l)-1].Terms[0], l[len(l)-1].Terms[1]
	if n := slow.Packets + slow.ExcessPackets; n != 200 || slow.ExcessPackets == 0 || rest.Packets > 20 {
		t.Errorf("%+v, others %+v", slow, rest)
	}
}
