package firewall

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/testutil"
)

const sessions = `interfaces { eth89 { family inet { address 10.88.0.1/24; } } eth90;
  l2tp89 { family inet { address 10.88.1.1/24; } l2tp { encapsulation ip; remote-address 10.88.0.2; local-interface eth89; tunnel-id 1; remote-tunnel-id 2; session-id 89; remote-session-id 90; } }
  l2tp91 { family inet { address 10.88.2.1/24; } l2tp { encapsulation udp; remote-address 10.88.0.2; local-address 10.88.0.1; remote-port 1702; tunnel-id 3; remote-tunnel-id 4; session-id 91; remote-session-id 92; } }
  l2tp93 { l2tp { encapsulation udp; remote-address 10.88.0.2; local-address 10.88.0.1; local-port 9; tunnel-id 5; remote-tunnel-id 6; session-id 93; remote-session-id 94; } disable; }
  wg89 { wireguard { private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; listen-port 51889; local-address 10.88.2.1; } } }
`

func TestSessionRules(t *testing.T) {
	const over, port = "ip saddr 10.88.0.2 ip daddr 10.88.0.1 ", "\t\tudp dport { 1701 } drop\n"
	accept := "\t\tiifname != \"vrf-*\" " + over + "meta l4proto 115 @th,0,32 89 accept\n" +
		"\t\tiifname != \"vrf-*\" " + over + "udp sport 1702 udp dport 1701 @th,96,32 91 accept\n"
	got := Render(parse(t, sessions))
	if strings.Count(got, accept) != 2 || !strings.Contains(got, accept+"\t\tfrag nexthdr { 0, 43, 44, 51, 60, 135 } drop\n\t\tmeta l4proto 115 frag frag-off != 0 accept\n\t\tmeta l4proto 115 drop\n"+port) || !strings.Contains(got, "meta l4proto 115 counter") {
		t.Errorf("got:\n%s", got)
	}
	got = Render(parse(t, sessions+"interfaces { gre1 { tunnel { remote-address 192.0.2.9; } } } firewall { control-plane { disable; } }"))
	if strings.Count(got, accept) != 1 {
		t.Errorf("not protected:\n%s", got)
	}
	got = Render(parse(t, strings.Replace(sessions, "remote-address 10.88.0.2; local-interface eth89;", "remote-address 10.88.0.2; local-interface eth89; routing-instance red;", 1)+
		"routing-instances { red { interface eth89; } }"))
	if !strings.Contains(got, `iifname "vrf-red" `+over+"meta l4proto 115 @th,0,32 89 accept") {
		t.Errorf("got:\n%s", got)
	}
	if got := Render(parse(t, protected)); strings.Contains(got, "115") {
		t.Errorf("there is no session:\n%s", got)
	}
}

// TestSessionFromElsewhere: the kernel looks at the session ID only, wherever a packet
// comes from. And like in TestTunnelInTunnel, WireGuard goes through a session.
func TestSessionFromElsewhere(t *testing.T) {
	testutil.RequireNamespace(t)
	if _, err := os.Stat("/sys/module/l2tp_eth"); err != nil {
		t.Skip("the modules for L2TP are not loaded")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := netif.Kernel{}
	check(k.CreateInstance("nested"))
	defer func() { check(k.Delete("vrf-nested")) }()
	a := netlink.NewLinkAttrs()
	a.Name = "eth89"
	check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: a, PeerName: "eth90"}))
	defer func() { check(k.Delete("eth89")) }()
	up := func(name, instance string, addresses ...string) {
		t.Helper()
		check(k.SetInstance(name, instance))
		check(k.SetUp(name, true))
		for _, a := range addresses {
			check(k.AddAddress(name, netip.MustParsePrefix(a)))
		}
	}
	up("eth89", "", "10.88.0.1/24")
	up("eth90", "nested", "10.88.0.2/24", "10.88.0.3/24")
	c := parse(t, sessions+`interfaces {
  l2tp90 { l2tp { encapsulation ip; remote-address 10.88.0.1; local-address 10.88.0.2; routing-instance nested; tunnel-id 2; remote-tunnel-id 1; session-id 90; remote-session-id 89; } }
  l2tp92 { l2tp { encapsulation udp; remote-address 10.88.0.1; local-address 10.88.0.2; local-port 1702; routing-instance nested; tunnel-id 4; remote-tunnel-id 3; session-id 92; remote-session-id 91; } } }
routing-instances { nested { interface [ eth90 l2tp90 l2tp92 ]; } }`)
	var near []interfaces.Session
	for _, s := range interfaces.Sessions(c) {
		if s.Instance == "" && !s.Disabled {
			near = append(near, s)
		}
	}
	for i, s := range near {
		check(k.CreateL2TP(s.Name, s.L2TPSession))
		defer func() { check(k.Delete(s.Name)) }()
		far := s.L2TPSession
		far.Local, far.Remote, far.LocalPort, far.RemotePort, far.ID, far.RemoteID, far.Instance = s.Remote, s.Local, s.RemotePort, s.LocalPort, s.RemoteID, s.ID, "nested"
		far.SessionID, far.RemoteSessionID = s.RemoteSessionID, s.SessionID
		name := fmt.Sprintf("l2tp%d", s.RemoteSessionID)
		check(k.CreateL2TP(name, far))
		defer func() { check(k.Delete(name)) }()
		up(s.Name, "", fmt.Sprintf("10.88.%d.1/24", i+1))
		up(name, "nested", fmt.Sprintf("10.88.%d.2/24", i+1))
	}

	// Frames of a stranger who knows the ID of the session. IPv6 sends a few at any time.
	forge := func() {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, 115)
		check(err)
		defer func() { _ = unix.Close(fd) }()
		check(unix.BindToDevice(fd, "vrf-nested"))
		check(unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{10, 88, 0, 3}}))
		frame := append(binary.BigEndian.AppendUint32(nil, 89), make([]byte, 60)...)
		for i := range 6 {
			frame[4+i] = 0xff
		}
		for range 50 {
			check(unix.Sendto(fd, frame, 0, &unix.SockaddrInet4{Addr: [4]byte{10, 88, 0, 1}}))
		}
		time.Sleep(50 * time.Millisecond)
	}
	received := func() uint64 {
		l, err := netlink.LinkByName("l2tp89")
		check(err)
		return l.Attrs().Statistics.RxPackets
	}
	before := received()
	forge()
	if received()-before < 50 {
		t.Error("the kernel refuses them itself, so this test shows nothing")
	}
	f := New(nft.Exec)
	defer unload(t)
	check(f.Apply(context.Background(), c))
	before = received()
	forge()
	if n := received() - before; n > 20 {
		t.Errorf("accepted %d packets of a stranger", n)
	}

	mark := interfaces.Outers(c)[0].Mark()
	for _, tt := range []struct {
		to   string
		mark uint32
	}{{"10.88.1.2:5389", 0}, {"10.88.2.2:5389", 0}, {"10.88.2.2:5390", mark}} {
		l := net.ListenConfig{Control: on(func(fd int) error { return unix.BindToDevice(fd, "vrf-nested") })}
		peer, err := l.ListenPacket(context.Background(), "udp", tt.to)
		check(err)
		defer func() { _ = peer.Close() }()
		d := net.Dialer{Control: on(func(fd int) error { return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(tt.mark)) })}
		out, err := d.Dial("udp", tt.to)
		check(err)
		defer func() { _ = out.Close() }()
		for range 5 {
			_, err = out.Write([]byte("x"))
			check(err)
			check(peer.SetReadDeadline(time.Now().Add(300 * time.Millisecond)))
			if _, _, err = peer.ReadFrom(make([]byte, 10)); err == nil {
				break
			}
		}
		if err != nil {
			t.Errorf("%+v: nothing arrived: %v", tt, err)
		}
	}
}

// TestLargeFrames: without the connection table, IPv6 packets arrive in parts that the
// firewall sees one by one.
func TestLargeFrames(t *testing.T) {
	testutil.RequireNamespace(t)
	if _, err := os.Stat("/sys/module/l2tp_eth"); err != nil {
		t.Skip("the modules for L2TP are not loaded")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := netif.Kernel{}
	check(k.CreateInstance("nested"))
	defer func() { check(k.Delete("vrf-nested")) }()
	a := netlink.NewLinkAttrs()
	a.Name = "eth89"
	check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: a, PeerName: "eth90"}))
	defer func() { check(k.Delete("eth89")) }()
	c := parse(t, `interfaces { eth89 { family inet6 { address 2001:db8:88::1/64; } } eth90 { family inet6 { address 2001:db8:88::2/64; } }
  l2tp89 { l2tp { encapsulation ip; remote-address 2001:db8:88::2; local-interface eth89; tunnel-id 1; remote-tunnel-id 2; session-id 89; remote-session-id 90; } }
  l2tp90 { l2tp { encapsulation ip; remote-address 2001:db8:88::1; local-interface eth90; routing-instance nested; tunnel-id 2; remote-tunnel-id 1; session-id 90; remote-session-id 89; } } }
routing-instances { nested { interface [ eth90 l2tp90 ]; } } firewall { control-plane { disable; } }`)
	f := New(nft.Exec)
	check(f.Apply(context.Background(), c))
	defer unload(t)
	up := func(name, instance, address string) {
		t.Helper()
		check(k.SetInstance(name, instance))
		check(k.SetUp(name, true))
		check(k.AddAddress(name, netip.MustParsePrefix(address)))
	}
	up("eth89", "", "2001:db8:88::1/64")
	up("eth90", "nested", "2001:db8:88::2/64")
	for i, s := range interfaces.Sessions(c) {
		check(k.CreateL2TP(s.Name, s.L2TPSession))
		defer func() { check(k.Delete(s.Name)) }()
		check(k.SetMTU(s.Name, 1500))
		up(s.Name, []string{"", "nested"}[i], fmt.Sprintf("10.89.1.%d/24", i+1))
	}
	l, err := net.ListenPacket("udp", "10.89.1.1:5391")
	check(err)
	defer func() { _ = l.Close() }()
	d := net.Dialer{Control: on(func(fd int) error { return unix.BindToDevice(fd, "vrf-nested") })}
	out, err := d.Dial("udp", "10.89.1.1:5391")
	check(err)
	defer func() { _ = out.Close() }()
	for range 10 {
		_, err = out.Write(make([]byte, 1450))
		check(err)
		check(l.SetReadDeadline(time.Now().Add(300 * time.Millisecond)))
		if _, _, err = l.ReadFrom(make([]byte, 2000)); err == nil {
			break
		}
	}
	if err != nil {
		t.Errorf("nothing arrived: %v", err)
	}

	// A stranger hides the protocol: the first part has only a header that announces another
	// one, and the second part has no beginning.
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_RAW)
	check(err)
	defer func() { _ = unix.Close(fd) }()
	check(unix.BindToDevice(fd, "vrf-nested"))
	from, to := netip.MustParseAddr("2001:db8:88::3").As16(), netip.MustParseAddr("2001:db8:88::1").As16()
	part := func(id byte, offsetAndMore byte, data []byte) {
		const options, fragment = 60, 44
		header := slices.Concat([]byte{0x60, 0, 0, 0, 0, byte(8 + len(data)), fragment, 64}, from[:], to[:])
		check(unix.Sendto(fd, slices.Concat(header, []byte{options, 0, 0, offsetAndMore, 0, 0, 0, id}, data), 0, &unix.SockaddrInet6{Addr: to}))
	}
	received := func() uint64 {
		l, err := netlink.LinkByName("l2tp89")
		check(err)
		return l.Attrs().Statistics.RxPackets
	}
	frame := slices.Concat([]byte{0, 0, 0, 89, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, make([]byte, 54))
	before := received()
	for id := range byte(50) {
		part(id+1, 1, []byte{60, 0, 1, 4, 0, 0, 0, 0})
		part(id+1, 8, append([]byte{115, 0, 1, 4, 0, 0, 0, 0}, frame...))
	}
	time.Sleep(100 * time.Millisecond)
	if n := received() - before; n > 20 {
		t.Errorf("accepted %d frames of a stranger", n)
	}
}

const segments = `interfaces { eth89 { family inet { address 10.88.0.1/24; } family inet6 { address 2001:db8:88::1/64; } }
  vxlan10 { family inet { address 10.89.1.1/24; } vxlan { vni 10; remote-address [ 10.88.0.2 10.88.0.4 ]; local-interface eth89; } }
  vxlan11 { vxlan { vni 11; port 8472; remote-address 2001:db8:88::2; local-interface eth89; } }
  vxlan12 { disable; vxlan { vni 12; port 9; remote-address 10.88.0.2; local-interface eth89; } } }
`

func TestSegmentRules(t *testing.T) {
	const accept = "\t\tiifname != \"vrf-*\" ip saddr { 10.88.0.2, 10.88.0.4 } ip daddr 10.88.0.1 udp dport 4789 @th,96,24 10 accept\n" +
		"\t\tiifname != \"vrf-*\" ip6 saddr { 2001:db8:88::2 } ip6 daddr 2001:db8:88::1 udp dport 8472 @th,96,24 11 accept\n"
	got := Render(parse(t, segments))
	if strings.Count(got, accept) != 2 || !strings.Contains(got, "udp dport { 4789, 8472 } drop\n") {
		t.Errorf("got:\n%s", got)
	}
}

// TestSegmentFromElsewhere: the kernel looks at the VNI only, wherever a packet comes from.
func TestSegmentFromElsewhere(t *testing.T) {
	testutil.RequireNamespace(t)
	if _, err := os.Stat("/sys/module/vxlan"); err != nil {
		t.Skip("the module for VXLAN is not loaded")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := netif.Kernel{}
	check(k.CreateInstance("nested"))
	defer func() { check(k.Delete("vrf-nested")) }()
	a := netlink.NewLinkAttrs()
	a.Name = "eth89"
	check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: a, PeerName: "eth90"}))
	defer func() { check(k.Delete("eth89")) }()
	check(k.SetInstance("eth90", "nested"))
	for name, l := range map[string][]string{"eth89": {"10.88.0.1/24", "2001:db8:88::1/64"}, "eth90": {"10.88.0.2/24", "10.88.0.3/24", "2001:db8:88::2/64", "2001:db8:88::3/64"}} {
		check(k.SetUp(name, true))
		for _, a := range l {
			check(k.AddAddress(name, netip.MustParsePrefix(a)))
		}
	}
	c := parse(t, segments+"firewall { control-plane { disable; } }")
	for _, s := range interfaces.Segments(c) {
		check(k.CreateVXLAN(s.Name, s.VXLANSegment))
		defer func() { check(k.Delete(s.Name)) }()
		check(k.SetRemotes(s.Name, s.Remotes))
		check(k.SetUp(s.Name, !s.Disabled))
	}
	received := func(name string) uint64 {
		l, err := netlink.LinkByName(name)
		check(err)
		return l.Attrs().Statistics.RxPackets
	}
	// send writes 50 frames from an address of eth90.
	send := func(from, to string, vni byte) {
		var out net.Conn
		for range 30 { // an IPv6 address is not usable at once
			var err error
			d := net.Dialer{LocalAddr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(from), 0)), Control: on(func(fd int) error { return unix.BindToDevice(fd, "vrf-nested") })}
			if out, err = d.Dial("udp", to); err == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if out == nil {
			t.Fatalf("no connection from %s", from)
		}
		defer func() { _ = out.Close() }()
		for range 50 {
			_, _ = out.Write(slices.Concat([]byte{8, 0, 0, 0, 0, 0, vni, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 1}, make([]byte, 50)))
			time.Sleep(time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
	}
	f := New(nft.Exec)
	for _, protected := range []bool{false, true} {
		if protected {
			check(f.Apply(context.Background(), c))
			defer unload(t)
		}
		for _, x := range []struct {
			name, from, to string
			vni            byte
			friend         bool
		}{{"vxlan10", "10.88.0.2", "10.88.0.1:4789", 10, true}, {"vxlan10", "10.88.0.3", "10.88.0.1:4789", 10, false},
			{"vxlan11", "2001:db8:88::2", "[2001:db8:88::1]:8472", 11, true}, {"vxlan11", "2001:db8:88::3", "[2001:db8:88::1]:8472", 11, false}} {
			before := received(x.name)
			send(x.from, x.to, x.vni)
			if n, want := received(x.name)-before, x.friend || !protected; n >= 50 != want {
				t.Errorf("firewall %v: %+v: accepted %d of 50", protected, x, n)
			}
		}
	}
}

// on makes f work on a new socket.
func on(f func(fd int) error) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		return errors.Join(c.Control(func(fd uintptr) { err = f(int(fd)) }), err)
	}
}
