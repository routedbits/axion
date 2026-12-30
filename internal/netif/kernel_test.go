package netif

import (
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"
)

// These tests change the network configuration, so they only run inside a
// network namespace of their own: see "make test".
func requireNamespace(t *testing.T) Kernel {
	t.Helper()
	if os.Getenv("AXION_NETNS") == "" {
		t.Skip("needs a private network namespace (make test)")
	}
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
