package dhcprelay

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/supervise"
	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/internal/vrf"
)

// cable connects a card of this router with one of somebody else, who is in an instance
// of their own, as the kernel would take shortcuts otherwise.
func cable(t *testing.T, own string, addresses []string, other, instance string, others []string) {
	t.Helper()
	k := netif.Kernel{}
	attrs := netlink.NewLinkAttrs()
	attrs.Name = own
	err := errors.Join(netlink.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: other}), k.CreateInstance(instance), k.SetInstance(other, instance), k.SetUp(own, true), k.SetUp(other, true))
	t.Cleanup(func() { _ = errors.Join(k.Delete(own), k.Delete(vrf.Device(instance))) })
	for name, l := range map[string][]string{own: addresses, other: others} {
		for _, a := range l {
			err = errors.Join(err, k.AddAddress(name, netip.MustParsePrefix(a)))
		}
	}
	if err != nil {
		t.Fatal(err)
	}
}

// socket is that of a host or a server.
func socket(t *testing.T, network, address, device string) *net.UDPConn {
	t.Helper()
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		return errors.Join(c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1) }), err, outbound.Bind(c, device))
	}}
	c, err := lc.ListenPacket(t.Context(), network, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c.(*net.UDPConn)
}

func read(c *net.UDPConn, wait time.Duration) ([]byte, netip.AddrPort, error) {
	b := make([]byte, 2000)
	_ = c.SetReadDeadline(time.Now().Add(wait))
	n, from, err := c.ReadFromUDPAddrPort(b)
	return b[:n], from, err
}

// TestRelay has a host at one end of a cable, this router at the other, and a server
// behind it.
func TestRelay(t *testing.T) {
	testutil.RequireNamespace(t)
	cable(t, "lan9", []string{"10.99.0.1/24", "2001:db8:99::1/64"}, "pc9", "pc", []string{"10.99.0.50/24", "fe80::9/64"})
	cable(t, "up9", []string{"198.51.100.1/24", "2001:db8:67::1/64"}, "srv9", "srv", []string{"198.51.100.67/24", "198.51.100.68/24", "2001:db8:67::67/64", "2001:db8:67::68/64"})

	log := slog.New(slog.DiscardHandler)
	a := &Agent{Log: log, Parts: &supervise.Supervisor{Log: log}}
	defer a.Configure(nil)
	for _, x := range []struct {
		name                   string
		relay                  Relay
		host, server, stranger *net.UDPConn
		to                     string
		request, foreign       []byte
		answer                 func([]byte) []byte
		want                   byte // the first of what the host gets
	}{
		{"inet", Relay{Interface: "lan9", Servers: []netip.Addr{netip.MustParseAddr("198.51.100.67")}, Source: netip.MustParseAddr("198.51.100.1"), Network: netip.MustParseAddr("10.99.0.1")},
			socket(t, "udp4", "0.0.0.0:68", "pc9"), socket(t, "udp4", "198.51.100.67:67", "srv9"), socket(t, "udp4", "198.51.100.68:67", "srv9"), "255.255.255.255:67", discover, message4(bootRequest, []byte{82, 2, 1, 0}),
			func(b []byte) []byte { b[0] = bootReply; return b }, bootReply},
		{"inet6", Relay{Interface: "lan9", Servers: []netip.Addr{netip.MustParseAddr("2001:db8:67::67")}, Source: netip.MustParseAddr("2001:db8:67::1"), Network: netip.MustParseAddr("2001:db8:99::1")},
			socket(t, "udp6", "[fe80::9%pc9]:546", "pc9"), socket(t, "udp6", "[2001:db8:67::67]:547", "srv9"), socket(t, "udp6", "[2001:db8:67::68]:547", "srv9"), "[ff02::1:2%pc9]:547", solicit, []byte{relayForward, 0, 0, 0},
			func(b []byte) []byte { b[0] = relayReply; b[bytes.Index(b, solicit)] = 2; return b }, 2},
	} {
		t.Run(x.name, func(t *testing.T) {
			a.Configure([]Relay{x.relay})
			to := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(x.to))
			var b []byte
			var from netip.AddrPort
			var err error
			for range 50 { // hosts repeat what gets no answer
				if _, err = x.host.WriteTo(x.request, to); err != nil {
					t.Fatal(err)
				}
				if b, from, err = read(x.server, 200*time.Millisecond); err == nil {
					break
				}
			}
			if err != nil || from.Addr().Unmap() != x.relay.Source {
				t.Fatalf("server got % x from %v, %v", b, from, err)
			}
			if _, err := x.server.WriteToUDPAddrPort(x.answer(b), from); err != nil {
				t.Fatal(err)
			}
			if b, _, err := read(x.host, 5*time.Second); err != nil || b[0] != x.want {
				t.Errorf("host got % x, %v", b, err)
			}
			if _, err := x.host.WriteTo(x.foreign, to); err != nil {
				t.Fatal(err)
			}
			if b, _, err := read(x.server, 300*time.Millisecond); err == nil {
				t.Errorf("server got the message of another relay: % x", b)
			}
			s := a.Status()
			if len(s) != 1 || s[0].Requests == 0 || s[0].Replies != 1 || s[0].Dropped != 1 || s[0].Family != x.name {
				t.Errorf("%+v", s)
			}
			// Somebody else who answers.
			stranger := x.stranger
			if _, err := stranger.WriteToUDPAddrPort(x.answer(mustRequest(t, x.relay)), from); err != nil {
				t.Fatal(err)
			}
			if b, _, err := read(x.host, 300*time.Millisecond); err == nil {
				t.Errorf("host got the answer of a stranger: % x", b)
			}
		})
	}
	a.Configure(nil)
	if s := a.Status(); len(s) != 0 {
		t.Errorf("%+v", s)
	}
}

func mustRequest(t *testing.T, r Relay) []byte {
	t.Helper()
	b, err := request4(discover, r.Interface, r.Source, r.Network)
	if r.v6() {
		b, err = request6(solicit, r.Interface, r.Network, netip.MustParseAddr("fe80::9"))
	}
	if err != nil {
		t.Fatal(fmt.Errorf("request: %w", err))
	}
	return b
}
