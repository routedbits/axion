package firewall

import (
	"bytes"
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
	check(netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth58"}}))
	t.Cleanup(func() { _ = k.Delete("eth58") })
	for _, name := range []string{"eth49", "eth48", "eth58"} {
		check(k.SetUp(name, true))
	}
	eth48, eth49 := must1(netlink.LinkByName("eth48")), must1(netlink.LinkByName("eth49"))
	check(k.AddAddress("eth48", netip.MustParsePrefix("10.9.48.1/24")))
	check(k.AddAddress("eth58", netip.MustParsePrefix("10.9.58.1/24")))
	check(netlink.AddrAdd(eth48, &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("2001:db8:48::1"), Mask: net.CIDRMask(64, 128)}, Flags: unix.IFA_F_NODAD}))

	s, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	check(err)
	defer func() { _ = unix.Close(s) }()
	// fragment is one of two with 1400 bytes each, the first has the ports.
	fragment := func(to netip.Addr, id uint16, first bool) []byte {
		b := append(bytes.Clone(eth48.Attrs().HardwareAddr), make([]byte, 6)...)
		offset := uint16(0x2000) // more will follow
		if !first {
			offset = 1400 / 8
		}
		if to.Is4() {
			ip := binary.BigEndian.AppendUint16([]byte{0x45, 0}, 1420)
			ip = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(ip, id), offset)
			ip = append(ip, 64, unix.IPPROTO_UDP, 0, 0, 10, 9, 48, 2)
			ip = append(ip, to.AsSlice()...)
			sum := uint32(0)
			for i := 0; i < 20; i += 2 {
				sum += uint32(binary.BigEndian.Uint16(ip[i:]))
			}
			binary.BigEndian.PutUint16(ip[10:], ^uint16(sum+sum>>16))
			b = append(append(b, 0x08, 0x00), ip...)
		} else {
			more := uint16(1)
			if !first {
				more = 1400
			}
			b = binary.BigEndian.AppendUint16(append(b, 0x86, 0xdd, 0x60, 0, 0, 0), 1408)
			b = append(append(b, unix.IPPROTO_FRAGMENT, 64), net.ParseIP("2001:db8:48::2")...)
			b = binary.BigEndian.AppendUint16(append(append(b, to.AsSlice()...), unix.IPPROTO_UDP, 0), more)
			b = binary.BigEndian.AppendUint16(append(b, 0, 0), id)
		}
		data := make([]byte, 1400)
		if first {
			binary.BigEndian.PutUint16(data[2:], 7)
			binary.BigEndian.PutUint16(data[4:], 2800)
			if !to.Is4() {
				data[6] = 1 // a checksum that is wrong. It may only be missing with IPv4
			}
		}
		return append(b, data...)
	}
	t.Cleanup(func() { _ = New(nft.Exec).Apply(t.Context(), parse(t, "")) })
	for _, x := range []struct{ hook, to string }{{"forward", "10.9.58.2"}, {"input", "2001:db8:48::1"}, {"input", "10.9.48.1"}} {
		if b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); x.hook == "forward" && (err != nil || string(b) != "1\n") {
			t.Log("the container does not forward packets")
			continue
		}
		f := New(nft.Exec)
		check(f.Apply(t.Context(), parse(t, `firewall { control-plane disable; `+x.hook+` F; filter F { default-action accept;
  term slow { from { protocol udp; destination-port 7; } then { maximum-rate 64k; accept; } } } }`)))
		for id := range uint16(200) {
			for _, first := range []bool{true, false} {
				check(unix.Sendto(s, fragment(netip.MustParseAddr(x.to), id, first), 0, &unix.SockaddrLinklayer{Ifindex: eth49.Attrs().Index}))
			}
		}
		time.Sleep(100 * time.Millisecond)
		l, err := f.Filters(t.Context())
		check(err)
		slow, rest := l[len(l)-1].Terms[0], l[len(l)-1].Terms[1]
		if n := slow.Packets + slow.ExcessPackets; n != 200 || slow.ExcessPackets == 0 || rest.Packets > 20 {
			t.Errorf("%s: %+v, others %+v", x.to, slow, rest)
		}
		// Joining them must not fill the table of connections.
		for _, family := range []netlink.InetFamily{unix.AF_INET, unix.AF_INET6} {
			flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, family)
			check(err)
			for _, flow := range flows { // those of other tests may still be there
				if flow.Forward.DstIP.Equal(net.ParseIP(x.to)) {
					t.Errorf("%s: connection %v", x.to, flow)
				}
			}
		}
	}
}
