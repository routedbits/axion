package netif

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jvoss/axion/internal/testutil"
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
	k := requireNamespace(t)
	if err := k.Create("wg0", WireGuard); err != nil {
		t.Skipf("kernel without WireGuard: %v", err)
	}
	defer func() { must(t, k.Delete("wg0")) }()
	priv, pub, err := GenerateKey()
	must(t, err)
	_, peer1, _ := GenerateKey()
	psk, peer2, _ := GenerateKey()
	allowed := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("2001:db8::/64")}
	tun := Tunnel{PrivateKey: priv, ListenPort: 51820, Peers: []Peer{
		{PublicKey: peer1, Endpoint: netip.MustParseAddrPort("192.0.2.1:51820"), AllowedIPs: allowed, Keepalive: 25 * time.Second},
		{PublicKey: peer2, PresharedKey: psk},
	}}
	must(t, k.SetTunnel("wg0", tun))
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
	must(t, k.SetTunnel("wg0", tun))
	if s, err = k.Tunnels(); err != nil || len(s[0].Peers) != 1 || s[0].Peers[0].PublicKey != peer1 {
		t.Errorf("peer was not removed: %+v, %v", s, err)
	}
	for _, bad := range []Tunnel{
		{PrivateKey: "x"},
		{PrivateKey: priv, Peers: []Peer{{PublicKey: "x"}}},
		{PrivateKey: priv, Peers: []Peer{{PublicKey: peer1, PresharedKey: "x"}}},
	} {
		if k.SetTunnel("wg0", bad) == nil {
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
