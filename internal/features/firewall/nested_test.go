package firewall

import (
	"context"
	"errors"
	"net"
	"net/netip"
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

// TestTunnelInTunnel: WireGuard with a source address through a GRE tunnel. The
// kernel copies the mark of a packet to the one that carries it, which must keep
// its own source all the same.
func TestTunnelInTunnel(t *testing.T) {
	testutil.RequireNamespace(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := netif.Kernel{}
	if err := k.CreateInstance("nested"); errors.Is(err, unix.EOPNOTSUPP) {
		t.Skip("this kernel has no VRF module loaded")
	} else {
		check(err)
	}
	defer func() { check(k.Delete("vrf-nested")) }()
	a := netlink.NewLinkAttrs()
	a.Name = "eth89"
	check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: a, PeerName: "eth90"}))
	defer func() { check(k.Delete("eth89")) }()
	near, far := netip.MustParseAddr("10.88.0.1"), netip.MustParseAddr("10.88.0.2")
	check(k.CreateCarrier("gre89", netif.GRE, netif.Carrier{Local: near, Remote: far}))
	defer func() { check(k.Delete("gre89")) }()
	check(k.CreateCarrier("gre90", netif.GRE, netif.Carrier{Local: far, Remote: near, Instance: "nested"}))
	defer func() { check(k.Delete("gre90")) }()
	for _, x := range [][3]string{{"eth89", "", "10.88.0.1/24"}, {"eth90", "nested", "10.88.0.2/24"}, {"gre89", "", "10.88.1.1/24"}, {"gre90", "nested", "10.88.1.2/24"}} {
		if x[1] != "" {
			check(k.SetInstance(x[0], x[1]))
		}
		check(k.SetUp(x[0], true))
		check(k.AddAddress(x[0], netip.MustParsePrefix(x[2])))
	}

	c := parse(t, `interfaces { eth89 { family inet { address 10.88.0.1/24; } } eth90;
  gre89 { family inet { address 10.88.1.1/24; } tunnel { remote-address 10.88.0.2; local-address 10.88.0.1; } }
  gre90 { tunnel { remote-address 10.88.0.1; local-address 10.88.0.2; routing-instance nested; } }
  wg89 { wireguard { private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; listen-port 51889; local-address 10.88.1.1; } } }
routing-instances { nested { interface [ eth90 gre90 ]; } }`)
	mark := interfaces.Outers(c)[0].Mark()
	f := New(nft.Exec)
	defer func() { check(f.Apply(context.Background(), parse(t, ""))) }()
	check(f.Apply(context.Background(), c))

	l := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		return errors.Join(c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), "vrf-nested") }), err)
	}}
	peer, err := l.ListenPacket(context.Background(), "udp", "10.88.1.2:5389")
	check(err)
	defer func() { _ = peer.Close() }()
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error { // as WireGuard sends
		var err error
		return errors.Join(c.Control(func(fd uintptr) {
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
		}), err)
	}}
	out, err := d.Dial("udp", "10.88.1.2:5389")
	check(err)
	defer func() { _ = out.Close() }()
	for range 5 {
		_, err = out.Write([]byte("x"))
		check(err)
		check(peer.SetReadDeadline(time.Now().Add(300 * time.Millisecond)))
		if _, _, err = peer.ReadFrom(make([]byte, 10)); err == nil {
			return
		}
	}
	t.Errorf("nothing arrived: %v", err)
}
