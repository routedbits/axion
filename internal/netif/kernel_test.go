package netif

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/internal/vrf"
)

func requireNamespace(t *testing.T) Kernel {
	t.Helper()
	testutil.RequireNamespace(t)
	return Kernel{}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, k Kernel, name string) *Link {
	t.Helper()
	links, err := k.Links()
	must(t, err)
	for _, l := range links {
		if l.Name == name {
			return &l
		}
	}
	return nil
}

func TestKernelDummy(t *testing.T) {
	k := requireNamespace(t)
	must(t, k.Create("dum999999999999", Dummy)) // the longest name
	must(t, k.Delete("dum999999999999"))
	must(t, k.Create("dum0", Dummy))
	must(t, k.SetMTU("dum0", 1400))
	must(t, k.SetUp("dum0", true))
	v4, v6 := netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("2001:db8::1/128")
	for _, a := range []netip.Prefix{v4, v6, v4} { // adding twice is fine
		must(t, k.AddAddress("dum0", a))
	}
	l := link(t, k, "dum0")
	if l == nil || l.Kind != Dummy || !l.Up || !l.Carrier || l.MTU != 1400 ||
		!slices.Contains(l.Addresses, v4) || !slices.Contains(l.Addresses, v6) {
		t.Fatalf("got %+v", l)
	}
	must(t, k.DelAddress("dum0", v4))
	must(t, k.DelAddress("dum0", v4)) // already gone
	must(t, k.SetUp("dum0", false))
	if l = link(t, k, "dum0"); l.Up || slices.Contains(l.Addresses, v4) {
		t.Errorf("got %+v", l)
	}
	must(t, k.Delete("dum0"))
	if link(t, k, "dum0") != nil {
		t.Error("still there")
	}
}

func TestKernelLinkLocal(t *testing.T) {
	k := requireNamespace(t)
	must(t, k.Create("dum7", Dummy))
	defer func() { must(t, k.Delete("dum7")) }()
	l := link(t, k, "dum7")
	same, other := LinkLocal(l.MAC), netip.MustParsePrefix("fe80::1234/64")
	must(t, k.SetUp("dum7", true))
	if l = link(t, k, "dum7"); !slices.Equal(l.Addresses, []netip.Prefix{same}) || len(l.Assigned) != 0 {
		t.Errorf("of the kernel: %v, assigned %v", l.Addresses, l.Assigned)
	}
	// Also if somebody configures the one that the kernel would take.
	must(t, k.AddAddress("dum7", same))
	must(t, k.AddAddress("dum7", other))
	must(t, k.AddAddress("dum7", netip.MustParsePrefix("2001:db8::1/64")))
	if l = link(t, k, "dum7"); len(l.Addresses) != 3 || !slices.Equal(l.Assigned, []netip.Prefix{other}) {
		t.Errorf("%v, assigned %v", l.Addresses, l.Assigned)
	}
}

// TestKernelVLAN sends packets through a virtual cable, with one tag and two.
func TestKernelVLAN(t *testing.T) {
	k := requireNamespace(t)
	must(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth70"}, PeerName: "eth71"}))
	defer func() { must(t, k.Delete("eth70")) }()
	for _, n := range []string{"eth70", "eth71"} {
		must(t, k.SetUp(n, true))
	}
	tags := map[string]VLANTag{
		"eth70.200":     {Parent: "eth70", ID: 200, Protocol: Dot1AD},
		"eth70.200.100": {Parent: "eth70.200", ID: 100, Protocol: Dot1Q},
		"eth70.30":      {Parent: "eth70", ID: 30, Protocol: Dot1Q},
	}
	for _, n := range []string{"eth70.200", "eth70.200.100", "eth70.30"} {
		if err := k.CreateVLAN(n, tags[n]); errors.Is(err, unix.EOPNOTSUPP) {
			t.Skip("this kernel has no VLAN module loaded")
		} else {
			must(t, err)
		}
		// Names with dots are no problem there. Containers may not write it.
		if err := k.SetAdvertised(n, true, true); !errors.Is(err, unix.EROFS) {
			must(t, err)
		}
		must(t, k.SetUp(n, true))
		if l := link(t, k, n); l == nil || l.Kind != VLAN || l.VLAN == nil || *l.VLAN != tags[n] {
			t.Errorf("%s: %+v", n, l)
		}
	}
	if k.CreateVLAN("eth79.1", VLANTag{Parent: "eth79", ID: 1}) == nil {
		t.Error("created without a parent")
	}
	links, err := k.Links()
	must(t, err)
	var names []string
	for _, l := range links {
		if strings.HasPrefix(l.Name, "eth7") {
			names = append(names, l.Name)
		}
	}
	if want := []string{"eth70", "eth70.30", "eth70.200", "eth70.200.100", "eth71"}; !slices.Equal(names, want) {
		t.Errorf("order %v, want %v", names, want)
	}

	// What leaves the inner VLAN has both tags on the wire.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	must(t, err)
	defer func() { _ = unix.Close(fd) }()
	other, err := net.InterfaceByName("eth71")
	must(t, err)
	must(t, unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: other.Index}))
	must(t, unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1))
	must(t, unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}))
	must(t, k.AddAddress("eth70.200.100", netip.MustParsePrefix("10.70.0.1/24")))
	c, err := net.Dial("udp", "10.70.0.2:9") // asks for its address with ARP
	must(t, err)
	defer func() { _ = c.Close() }()
	_, _ = c.Write([]byte("x"))
	frame, control := make([]byte, 2000), make([]byte, 200)
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		n, cn, _, _, err := unix.Recvmsg(fd, frame, control, 0)
		if err != nil || n < 18 || binary.BigEndian.Uint16(frame[16:]) != unix.ETH_P_ARP || binary.BigEndian.Uint16(frame[12:]) != unix.ETH_P_8021Q {
			continue
		}
		messages, err := unix.ParseSocketControlMessage(control[:cn])
		must(t, err)
		for _, m := range messages {
			if m.Header.Level != unix.SOL_PACKET || m.Header.Type != unix.PACKET_AUXDATA {
				continue
			}
			// The kernel takes the outer tag off and tells it separately.
			outer, protocol := binary.NativeEndian.Uint16(m.Data[16:]), binary.NativeEndian.Uint16(m.Data[18:])
			if inner := binary.BigEndian.Uint16(frame[14:]); inner != 100 || outer != 200 || protocol != unix.ETH_P_8021AD {
				t.Errorf("tags %d (%#x) and %d", outer, protocol, inner)
			}
			return
		}
	}
	t.Error("no packet with two tags")
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func TestKernelErrors(t *testing.T) {
	k := requireNamespace(t)
	if k.Create("x0", "token-ring") == nil {
		t.Error("created an unsupported kind")
	}
	if k.SetUp("nope0", true) == nil || k.SetTunnel("nope0", Tunnel{}) == nil {
		t.Error("changed a missing interface")
	}
}

func TestKernelWireGuard(t *testing.T) {
	const name = "wg9999999999999" // the longest one
	k := requireNamespace(t)
	if err := k.Create(name, WireGuard); err != nil {
		t.Skipf("kernel without WireGuard: %v", err)
	}
	defer func() { must(t, k.Delete(name)) }()
	priv, pub, err := GenerateKey()
	must(t, err)
	_, peer1, _ := GenerateKey()
	psk, peer2, _ := GenerateKey()
	allowed := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("2001:db8::/64")}
	tun := Tunnel{PrivateKey: priv, ListenPort: 51820, Peers: []Peer{
		{PublicKey: peer1, Endpoint: netip.MustParseAddrPort("192.0.2.1:51820"), AllowedIPs: allowed, Keepalive: 25 * time.Second},
		{PublicKey: peer2, PresharedKey: psk},
	}}
	must(t, k.SetTunnel(name, tun))
	s, err := k.Tunnels()
	must(t, err)
	if len(s) != 1 || s[0].PublicKey != pub || s[0].ListenPort != 51820 || len(s[0].Peers) != 2 {
		t.Fatalf("got %+v", s)
	}
	i := slices.IndexFunc(s[0].Peers, func(p PeerStatus) bool { return p.PublicKey == peer1 })
	if p := s[0].Peers[i]; p.Endpoint != "192.0.2.1:51820" || !slices.Equal(p.AllowedIPs, allowed) || !p.LastHandshake.IsZero() {
		t.Errorf("got %+v", p)
	}
	tun.Peers = tun.Peers[:1]
	must(t, k.SetTunnel(name, tun))
	if s, err = k.Tunnels(); err != nil || len(s[0].Peers) != 1 || s[0].Peers[0].PublicKey != peer1 {
		t.Errorf("peer was not removed: %+v, %v", s, err)
	}
	for _, bad := range []Tunnel{
		{PrivateKey: "x"},
		{PrivateKey: priv, Peers: []Peer{{PublicKey: "x"}}},
		{PrivateKey: priv, Peers: []Peer{{PublicKey: peer1, PresharedKey: "x"}}},
	} {
		if k.SetTunnel(name, bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// TestInstance checks with the real kernel that instances are separate.
func TestInstance(t *testing.T) {
	testutil.RequireNamespace(t)
	k := Kernel{}
	if err := k.CreateInstance("red"); errors.Is(err, unix.EOPNOTSUPP) {
		t.Skip("this kernel has no VRF module loaded")
	} else {
		must(t, err)
	}
	must(t, localLast()) // again, which changes nothing
	for _, n := range []string{"dum7", "dum8"} {
		must(t, k.Create(n, Dummy))
		must(t, k.SetUp(n, true))
	}
	must(t, k.SetInstance("dum7", "red"))
	must(t, k.AddAddress("dum7", netip.MustParsePrefix("10.77.0.1/24")))
	must(t, k.AddAddress("dum8", netip.MustParsePrefix("10.78.0.1/24")))
	links, err := k.Links()
	must(t, err)
	instances := map[string]string{}
	for _, l := range links {
		instances[l.Name] = l.Instance
	}
	if instances["dum7"] != "red" || instances["dum8"] != "" {
		t.Errorf("instances %v", instances)
	}
	// source returns the address that packets to addr come from.
	source := func(device, addr string) string {
		d := net.Dialer{Timeout: time.Second, Control: func(_, _ string, c syscall.RawConn) error {
			var err error
			ctl := c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), device) })
			return errors.Join(ctl, err)
		}}
		c, err := d.Dial("udp", addr+":9")
		if err != nil {
			return "" // no route
		}
		defer func() { _ = c.Close() }()
		return c.LocalAddr().(*net.UDPAddr).IP.String()
	}
	for _, tt := range []struct{ device, addr, want string }{
		{"vrf-red", "10.77.0.2", "10.77.0.1"}, {"vrf-red", "10.77.0.1", "10.77.0.1"}, {"vrf-red", "10.78.0.1", ""}, {"", "10.78.0.1", "10.78.0.1"},
	} {
		if got := source(tt.device, tt.addr); got != tt.want {
			t.Errorf("%q to %s: from %q, want %q", tt.device, tt.addr, got, tt.want)
		}
	}
	if source("", "10.77.0.1") == "10.77.0.1" { // it may take the default route
		t.Error("an address of the instance is local everywhere")
	}
	must(t, k.SetInstance("dum7", ""))
	must(t, k.Delete("vrf-red"))
	must(t, k.Delete("dum7"))
	must(t, k.Delete("dum8"))
}

// TestLinksDuringChanges lists interfaces while addresses come and go.
func TestLinksDuringChanges(t *testing.T) {
	k := requireNamespace(t)
	must(t, k.Create("dum77", Dummy))
	defer func() { _ = k.Delete("dum77") }()
	for i := range 200 { // the kernel needs several messages for so many
		must(t, k.AddAddress("dum77", netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 9, 78, byte(i)}), 32)))
	}
	a := netip.MustParsePrefix("10.9.77.1/24")
	var done atomic.Bool
	var changes sync.WaitGroup
	changes.Go(func() {
		for !done.Load() {
			_ = k.AddAddress("dum77", a)
			_ = k.DelAddress("dum77", a)
			time.Sleep(time.Millisecond) // others do this at the same time
		}
	})
	defer changes.Wait()
	defer done.Store(true)
	for range 300 {
		links, err := k.Links()
		must(t, err)
		i := slices.IndexFunc(links, func(l Link) bool { return l.Name == "dum77" })
		if i < 0 || len(links[i].Addresses) < 200 {
			t.Fatal("the list is incomplete")
		}
	}
}

func TestRouteMarks(t *testing.T) {
	k := requireNamespace(t)
	rules := func() (out map[string]int) {
		out = map[string]int{}
		for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
			l, err := netlink.RuleList(family)
			must(t, err)
			for _, r := range l {
				switch r.Priority {
				case markRule:
					out[fmt.Sprint(r.Mark, " ", r.Table)]++
				case markRule + 1:
					out[fmt.Sprint(r.Mark, " stop")]++
				}
			}
		}
		return out
	}
	const mark = 1<<31 | 7
	first, second := fmt.Sprint(mark, " ", vrf.Table("one")), fmt.Sprint(mark+1, " ", vrf.Table("two"))
	stop, stop2 := fmt.Sprint(mark, " stop"), fmt.Sprint(mark+1, " stop")
	for _, tt := range []struct {
		marks map[uint32]string
		prune bool
		want  map[string]int
	}{
		{map[uint32]string{mark: "one"}, false, map[string]int{first: 2, stop: 2}},
		{map[uint32]string{mark: "one"}, true, map[string]int{first: 2, stop: 2}},
		{map[uint32]string{mark + 1: "two"}, false, map[string]int{first: 2, stop: 2, second: 2, stop2: 2}},
		{map[uint32]string{mark + 1: "two"}, true, map[string]int{second: 2, stop2: 2}},
		{nil, true, map[string]int{}},
	} {
		must(t, k.RouteMarks(tt.marks, tt.prune))
		if got := rules(); !maps.Equal(got, tt.want) {
			t.Errorf("%v, prune %v: rules %v, want %v", tt.marks, tt.prune, got, tt.want)
		}
	}

	// The instance has no table: nothing may leave through the default one.
	must(t, k.Create("dum9", Dummy))
	defer func() { must(t, k.Delete("dum9")) }()
	must(t, k.SetUp("dum9", true))
	must(t, k.AddAddress("dum9", netip.MustParsePrefix("10.79.0.1/24")))
	dial := func() error {
		d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
			var err error
			ctl := c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, 7) })
			return errors.Join(ctl, err)
		}}
		c, err := d.Dial("udp", "10.79.0.2:9")
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	must(t, dial())
	must(t, k.RouteMarks(map[uint32]string{7: "gone"}, true))
	if err := dial(); !errors.Is(err, unix.ENETUNREACH) {
		t.Errorf("a packet for a missing instance: %v", err)
	}
	must(t, k.RouteMarks(nil, true))
	must(t, dial())
}

func TestTunnelMark(t *testing.T) {
	key, _, err := GenerateKey()
	must(t, err)
	for _, tt := range []struct {
		have int
		want uint32
		set  bool
	}{{0, 0, false}, {7, 7, false}, {0, 7, true}, {7, 0, true}} {
		cfg, err := tunnelConfig(Tunnel{PrivateKey: key, Mark: tt.want}, &wgtypes.Device{FirewallMark: tt.have})
		must(t, err)
		if (cfg.FirewallMark != nil) != tt.set || tt.set && *cfg.FirewallMark != int(tt.want) {
			t.Errorf("%+v: got %v", tt, cfg.FirewallMark)
		}
	}
}

// TestCarriers sends packets through tunnels between two instances, in which
// the ends of a cable are. The same addresses are in use in a third one.
func TestCarriers(t *testing.T) {
	// Tests of other packages run in the same network: no name is used twice.
	k := requireNamespace(t)
	if err := k.CreateInstance("end1"); errors.Is(err, unix.EOPNOTSUPP) {
		t.Skip("this kernel has no VRF module loaded")
	} else {
		must(t, err)
	}
	defer func() { must(t, k.Delete("vrf-end1")) }()
	must(t, k.CreateInstance("end2"))
	defer func() { must(t, k.Delete("vrf-end2")) }()
	for _, n := range []string{"inside1", "inside2"} { // for the traffic inside
		must(t, k.CreateInstance(n))
		defer func() { must(t, k.Delete("vrf-"+n)) }()
	}
	a := netlink.NewLinkAttrs()
	a.Name = "veth-c1"
	must(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: a, PeerName: "veth-c2"}))
	defer func() { must(t, k.Delete("veth-c1")) }()
	for _, x := range [][]string{{"veth-c1", "end1", "10.82.0.1/24", "2001:db8:82::1/64"}, {"veth-c2", "end2", "10.82.0.2/24", "2001:db8:82::2/64"}} {
		must(t, k.SetInstance(x[0], x[1]))
		must(t, k.SetUp(x[0], true))
		for _, p := range x[2:] {
			must(t, k.AddAddress(x[0], netip.MustParsePrefix(p)))
		}
	}
	for _, tt := range []struct {
		kind, near, far string
		key             uint32
		any             bool // whether the near end leaves its address to the route
	}{{GRE, "10.82.0.1", "10.82.0.2", 0, true}, {GRE, "10.82.0.1", "10.82.0.2", 1<<32 - 1, false}, {GRE, "2001:db8:82::1", "2001:db8:82::2", 7, false},
		{IPIP, "10.82.0.1", "10.82.0.2", 0, true}, {IPIP, "2001:db8:82::1", "2001:db8:82::2", 0, false}} {
		tun1, tun2 := tt.kind+"81", tt.kind+"82"
		near, far := netip.MustParseAddr(tt.near), netip.MustParseAddr(tt.far)
		one, two := Carrier{near, far, tt.key, "end1"}, Carrier{far, near, tt.key, "end2"}
		if tt.any {
			one.Local = netip.Addr{}
		}
		must(t, k.CreateCarrier(tun1, tt.kind, one))
		must(t, k.CreateCarrier(tun2, tt.kind, two))
		if l := link(t, k, tun1); l.Kind != tt.kind || l.Tunnel == nil || *l.Tunnel != one || l.MAC != "" {
			t.Errorf("%+v: read back %+v, %+v", tt, l, l.Tunnel)
		}
		for i, n := range []string{tun1, tun2} {
			must(t, k.SetInstance(n, []string{"inside1", "inside2"}[i]))
			must(t, k.SetMTU(n, 1400))
			must(t, k.SetUp(n, true))
			must(t, k.AddAddress(n, netip.MustParsePrefix(fmt.Sprintf("10.83.0.%d/24", i+1))))
			must(t, k.AddAddress(n, netip.MustParsePrefix(fmt.Sprintf("2001:db8:83::%d/64", i+1))))
		}
		for _, to := range []string{"10.83.0.2", "2001:db8:83::2"} {
			if err := echo("vrf-inside1", "vrf-inside2", to, 1300); err != nil {
				t.Errorf("%+v to %s: %v", tt, to, err)
			}
		}
		must(t, k.Delete(tun1))
		must(t, k.Delete(tun2))
	}
	if err := k.CreateCarrier("tun81", "x", Carrier{}); err == nil {
		t.Error("created an unknown kind")
	}
	if err := k.CreateCarrier("tun81", GRE, Carrier{Remote: netip.MustParseAddr("10.82.0.2"), Instance: "none"}); err == nil {
		t.Error("created a tunnel in a missing instance")
	}
	links, err := k.Links()
	must(t, err)
	for _, l := range links {
		if l.Name == "gre0" || l.Name == "sit0" || l.Name == "ip6tnl0" {
			t.Errorf("a device of the kernel is listed: %+v", l)
		}
	}
}

// within makes a socket belong to a device.
func within(device string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		return errors.Join(c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), device) }), err)
	}
}

// echo sends a UDP packet to a server of its own and waits for the answer.
func echo(from, at, address string, size int) error {
	server, err := serveEcho(at, address)
	if err != nil {
		return err
	}
	defer func() { _ = server.Close() }()
	return ask(from, address, size)
}

func serveEcho(at, address string) (net.PacketConn, error) {
	ctx := context.Background()
	l := net.ListenConfig{Control: within(at)}
	var server net.PacketConn
	var err error
	for range 30 { // an IPv6 address is not usable at once
		if server, err = l.ListenPacket(ctx, "udp", net.JoinHostPort(address, "5301")); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}
	go func() {
		b := make([]byte, 2000)
		for {
			n, peer, err := server.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = server.WriteTo(b[:n], peer)
		}
	}()
	return server, nil
}

func ask(from, address string, size int) (err error) {
	for range 30 {
		d := net.Dialer{Control: within(from)}
		var c net.Conn
		if c, err = d.Dial("udp", net.JoinHostPort(address, "5301")); err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		_, _ = c.Write(make([]byte, size))
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		var n int
		n, err = c.Read(make([]byte, 2000))
		_ = c.Close()
		if err == nil && n == size {
			return nil
		}
	}
	return err
}
