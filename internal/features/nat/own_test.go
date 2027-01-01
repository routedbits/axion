package nat

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/testutil"
)

// TestOwnConnections: a source rule for everything leaves what the router itself
// sends alone, in a routing instance too. What it forwards is translated, also
// from an address that the router has in another instance.
//
//	client 10.87.2.2 -- router 10.87.2.1, 10.87.1.1, 10.87.9.1 -- server 10.87.1.2
func TestOwnConnections(t *testing.T) {
	testutil.RequireNamespace(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := netif.Kernel{}
	for _, n := range []string{"natrouter", "natserver"} {
		if err := k.CreateInstance(n); errors.Is(err, unix.EOPNOTSUPP) {
			t.Skip("this kernel has no VRF module loaded")
		} else {
			check(err)
		}
		defer func() { check(k.Delete("vrf-" + n)) }()
	}
	for _, names := range [][2]string{{"eth83", "eth84"}, {"eth85", "eth86"}, {"eth87", "eth88"}} {
		a := netlink.NewLinkAttrs()
		a.Name = names[0]
		check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: a, PeerName: names[1]}))
		defer func() { check(k.Delete(names[0])) }()
	}
	for _, n := range []string{"dum83", "dum84"} {
		check(k.Create(n, netif.Dummy))
		defer func() { check(k.Delete(n)) }()
	}
	for _, x := range [][]string{
		{"eth83", "natrouter", "10.87.1.1/24", "2001:db8:87:1::1/64"}, {"eth84", "natserver", "10.87.1.2/24", "2001:db8:87:1::2/64"},
		{"eth85", "natrouter", "10.87.2.1/24"}, {"eth86", ""},
		{"eth87", "", "10.87.3.1/24"}, {"eth88", "natserver", "10.87.3.2/24"},
		{"dum83", "natrouter", "10.87.9.1/32", "2001:db8:87:9::1/128"},
		{"dum84", "", "10.87.2.2/32"}, // the address of the client
	} {
		if x[1] != "" {
			check(k.SetInstance(x[0], x[1]))
		}
		check(k.SetUp(x[0], true))
		for _, p := range x[2:] {
			check(k.AddAddress(x[0], netip.MustParsePrefix(p)))
		}
	}
	// Some hosts drop packets from addresses without a route back (rp_filter).
	back, err := netlink.LinkByName("eth84")
	check(err)
	server, err := netlink.LinkByName("vrf-natserver")
	check(err)
	check(netlink.RouteAdd(&netlink.Route{
		LinkIndex: back.Attrs().Index, Table: int(server.(*netlink.Vrf).Table),
		Dst: &net.IPNet{IP: net.IPv4(10, 87, 9, 1), Mask: net.CIDRMask(32, 32)},
	}))
	f := New(nft.Exec)
	defer func() { check(f.Apply(context.Background(), parse(t, ""))) }()
	check(f.Apply(context.Background(), parse(t, `interfaces { eth83; eth87; } nat { source {
  rule A { from { out-interface [ eth83 eth87 ]; source-address 0.0.0.0/0; } then address 10.87.1.99; }
  rule B { from { out-interface eth83; source-address ::/0; } then address 2001:db8:87:1::99; } } }`)))

	within := func(device string) func(string, string, syscall.RawConn) error {
		return func(_, _ string, c syscall.RawConn) error {
			var err error
			return errors.Join(c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), device) }), err)
		}
	}
	for _, tt := range []struct{ from, source, server, want string }{
		{"vrf-natrouter", "", "10.87.1.2", "10.87.1.1"},
		{"vrf-natrouter", "10.87.9.1", "10.87.1.2", "10.87.9.1"},
		{"vrf-natrouter", "2001:db8:87:1::1", "2001:db8:87:1::2", "2001:db8:87:1::1"},
		{"vrf-natrouter", "2001:db8:87:9::1", "2001:db8:87:1::2", "2001:db8:87:9::1"},
		{"eth87", "", "10.87.3.2", "10.87.3.1"},      // in the default instance
		{"", "10.87.2.2", "10.87.1.2", "10.87.1.99"}, // from the client
	} {
		server, err := (&net.ListenConfig{Control: within("vrf-natserver")}).ListenPacket(context.Background(), "udp", net.JoinHostPort("", "5387"))
		check(err)
		d := net.Dialer{Control: within(tt.from)}
		if tt.source != "" {
			d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(tt.source)}
		}
		got := "nothing"
		// IPv6 addresses take a moment. Tests of the firewall run in the same
		// network and turn the connection table off for a while. Each try is a
		// new connection, as the kernel decides about NAT once for each.
		port := uint16(5000)
		for end := time.Now().Add(10 * time.Second); got != tt.want && time.Now().Before(end); port++ {
			if tt.from == "" {
				check(arrive("eth86", "eth85", tt.source, tt.server, port, 5387))
			} else {
				c, err := d.Dial("udp", net.JoinHostPort(tt.server, "5387"))
				if err != nil {
					time.Sleep(100 * time.Millisecond)
					continue
				}
				_, _ = c.Write([]byte("x"))
				check(c.Close())
			}
			_ = server.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if _, from, err := server.ReadFrom(make([]byte, 10)); err == nil {
				got = netip.MustParseAddrPort(from.String()).Addr().Unmap().String()
			}
		}
		check(server.Close())
		if got != tt.want {
			t.Errorf("from %s %s to %s: the server sees %s, want %s", tt.from, tt.source, tt.server, got, tt.want)
		}
	}
}

// arrive puts a UDP packet on a cable, as a machine at its other end would. One
// that this kernel sends itself would not be foreign to it.
func arrive(from, to, source, destination string, sport, dport uint16) error {
	out, err := net.InterfaceByName(from)
	if err != nil {
		return err
	}
	in, err := net.InterfaceByName(to)
	if err != nil {
		return err
	}
	p := []byte{0x45, 0, 0, 29, 0, 0, 0, 0, 64, unix.IPPROTO_UDP, 0, 0}
	p = append(append(p, net.ParseIP(source).To4()...), net.ParseIP(destination).To4()...)
	sum := uint32(0)
	for i := 0; i < len(p); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i:]))
	}
	binary.BigEndian.PutUint16(p[10:], ^uint16(sum+sum>>16))
	p = binary.BigEndian.AppendUint16(p, sport)
	p = binary.BigEndian.AppendUint16(p, dport)
	p = append(p, 0, 9, 0, 0, 'x')

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	to4 := &unix.SockaddrLinklayer{Protocol: 0x0008, Ifindex: out.Index, Halen: 6} // IPv4 in network order
	copy(to4.Addr[:], in.HardwareAddr)
	return unix.Sendto(fd, p, 0, to4)
}
