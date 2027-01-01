package firewall

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/testutil"
)

// TestOuterTag sends packets with one and two tags to a router with a unit that has two.
func TestOuterTag(t *testing.T) {
	testutil.RequireNamespace(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := netif.Kernel{}
	a := netlink.NewLinkAttrs()
	a.Name = "eth83"
	check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: a, PeerName: "eth84"}))
	defer func() { check(k.Delete("eth83")) }()

	c := parse(t, `interfaces { eth83 {
  unit 7 { vlan-tags { outer 0x88a8.7; inner 8; } family inet { address 10.83.0.1/24; } family inet6 { address 2001:db8:83::1/64; } }
  unit 9 { vlan-id 9; family inet { address 10.84.0.1/24; } }
  unit 10 { vlan-tags { outer 10; inner 8; } family inet { address 10.85.0.1/24; } } } }`)
	f := New(nft.Exec)
	check(f.Apply(t.Context(), c))
	defer func() { check(f.Apply(context.Background(), parse(t, ""))) }()
	// The feature for interfaces would also change those of other tests.
	check(k.SetUp("eth83", true))
	check(k.SetUp("eth84", true))
	for _, v := range []struct {
		name      string
		tag       netif.VLANTag
		addresses []string
	}{
		{"eth83.s7", netif.VLANTag{Parent: "eth83", ID: 7, Protocol: netif.Dot1AD}, nil},
		{"eth83.7", netif.VLANTag{Parent: "eth83.s7", ID: 8, Protocol: netif.Dot1Q}, []string{"10.83.0.1/24", "2001:db8:83::1/64"}},
		{"eth83.9", netif.VLANTag{Parent: "eth83", ID: 9, Protocol: netif.Dot1Q}, []string{"10.84.0.1/24"}},
		{"eth83.q10", netif.VLANTag{Parent: "eth83", ID: 10, Protocol: netif.Dot1Q}, nil},
		{"eth83.10", netif.VLANTag{Parent: "eth83.q10", ID: 8, Protocol: netif.Dot1Q}, []string{"10.85.0.1/24"}},
	} {
		check(k.CreateVLAN(v.name, v.tag))
		check(k.SetUp(v.name, true))
		for _, a := range v.addresses {
			check(k.AddAddress(v.name, netip.MustParsePrefix(a)))
		}
	}
	if got := interfaces.OuterDevices(c); !slices.Equal(got, []string{"eth83.s7", "eth83.q10"}) {
		t.Fatalf("the outer devices are %v", got)
	}

	server, err := net.ListenPacket("udp", ":8383")
	check(err)
	defer func() { _ = server.Close() }()
	card, err := net.InterfaceByName("eth83")
	check(err)
	peer, err := net.InterfaceByName("eth84")
	check(err)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	check(err)
	defer func() { _ = unix.Close(fd) }()
	id := uint16(0)
	datagram := slices.Concat(binary.BigEndian.AppendUint16(nil, 8383), binary.BigEndian.AppendUint16(nil, 8383), []byte{0, 24, 0, 0}, make([]byte, 16))
	// packet sends bytes of the datagram, all of them or a fragment.
	packet := func(to, from string, begin, end int, tags ...uint16) {
		t.Helper()
		a, b := netip.MustParseAddr(to), netip.MustParseAddr(from)
		part, offset := datagram[begin:end], uint16(begin) // in units of 8 bytes, 3 bits further left
		more := end < len(datagram)
		var ip []byte
		ethertype := uint16(0x0800)
		if a.Is4() {
			offset >>= 3
			if more {
				offset |= 0x2000
			}
			ip = binary.BigEndian.AppendUint16([]byte{0x45, 0}, uint16(20+len(part)))
			ip = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(ip, id), offset)
			ip = slices.Concat(ip, []byte{64, 17, 0, 0}, b.AsSlice(), a.AsSlice())
			binary.BigEndian.PutUint16(ip[10:], checksum(ip))
		} else {
			ethertype = 0x86dd
			whole := slices.Concat(b.AsSlice(), a.AsSlice(), []byte{0, 0, 0, byte(len(datagram)), 0, 0, 0, 17}, datagram)
			part = slices.Clone(part)
			if begin == 0 {
				binary.BigEndian.PutUint16(part[6:], checksum(whole))
			}
			if more {
				offset |= 1
			}
			ip = slices.Concat([]byte{0x60, 0, 0, 0, 0, byte(8 + len(part)), 44, 64}, b.AsSlice(), a.AsSlice(), []byte{17, 0})
			ip = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(ip, offset), 0)
			ip = binary.BigEndian.AppendUint16(ip, id)
		}
		frame := slices.Concat(card.HardwareAddr, peer.HardwareAddr)
		for _, v := range append(slices.Clone(tags), ethertype) { // tags may be a part of a longer slice
			frame = binary.BigEndian.AppendUint16(frame, v)
		}
		check(unix.Sendto(fd, slices.Concat(frame, ip, part, make([]byte, 20)), 0, &unix.SockaddrLinklayer{Ifindex: peer.Index}))
	}
	arrives := func(send func()) bool {
		t.Helper()
		for range 5 { // the interface may just have come up
			id++
			send()
			_ = server.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if _, _, err := server.ReadFrom(make([]byte, 100)); err == nil {
				return true
			}
		}
		return false
	}
	all := len(datagram)
	for _, u := range []struct {
		to, from string
		tags     []uint16
	}{
		{"10.83.0.1", "10.83.0.2", []uint16{0x88a8, 7, 0x8100, 8}},
		{"2001:db8:83::1", "2001:db8:83::2", []uint16{0x88a8, 7, 0x8100, 8}},
		{"10.84.0.1", "10.84.0.2", []uint16{0x8100, 9}},
		{"10.85.0.1", "10.85.0.2", []uint16{0x8100, 10, 0x8100, 8}},
	} {
		if !arrives(func() { packet(u.to, u.from, 0, all, u.tags...) }) {
			t.Errorf("%s: nothing arrives", u.to)
		}
		if !arrives(func() { packet(u.to, u.from, 0, 8, u.tags...); packet(u.to, u.from, 8, all, u.tags...) }) {
			t.Errorf("%s: no fragments arrive", u.to)
		}
		if len(u.tags) < 4 {
			continue
		}
		if arrives(func() { packet(u.to, u.from, 0, all, u.tags[:2]...) }) {
			t.Errorf("%s: arrives with only the outer tag", u.to)
		}
		if arrives(func() { packet(u.to, u.from, 0, 8, u.tags[:2]...); packet(u.to, u.from, 8, all, u.tags...) }) {
			t.Errorf("%s: a fragment with only the outer tag becomes a part of a packet", u.to)
		}
	}
	if arrives(func() { packet("10.84.0.1", "10.83.0.2", 0, all, 0x88a8, 7) }) {
		t.Error("only the outer tag: a packet to another unit arrives")
	}
}

// checksum is that of the Internet.
func checksum(b []byte) uint16 {
	sum := uint32(0)
	for i := 0; i < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
