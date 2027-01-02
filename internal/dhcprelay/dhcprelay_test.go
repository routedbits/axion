package dhcprelay

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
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

// cable connects a card of this router, in an instance or none, with one of somebody else,
// who is in an instance of their own, as the kernel would take shortcuts otherwise.
func cable(t *testing.T, own, inside string, addresses []string, other, instance string, others []string) {
	t.Helper()
	k := netif.Kernel{}
	attrs := netlink.NewLinkAttrs()
	attrs.Name = own
	err := errors.Join(netlink.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: other}), k.CreateInstance(instance), k.SetInstance(other, instance))
	t.Cleanup(func() { _ = errors.Join(k.Delete(own), k.Delete(vrf.Device(instance))) })
	if inside != "" {
		err = errors.Join(err, k.SetInstance(own, inside))
	}
	err = errors.Join(err, k.SetUp(own, true), k.SetUp(other, true))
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

// family is what differs between IPv4 and IPv6.
type family4or6 struct {
	network, host, servers string // sockets
	client                 string // the socket of the host
	source, lan, other     netip.Addr
	request, foreign       []byte
	answer                 func([]byte) []byte
	want                   byte // the first of what the host gets
}

var families = map[string]family4or6{
	"inet": {"udp4", "198.51.100.67", "255.255.255.255:67", "0.0.0.0:68", ip("198.51.100.1"), ip("10.99.0.1"), ip("10.98.0.1"),
		discover, message4(bootRequest, []byte{82, 2, 1, 0}), func(b []byte) []byte { b[0] = bootReply; return b }, bootReply},
	"inet6": {"udp6", "2001:db8:67::67", "[ff02::1:2%pc9]:547", "[fe80::9%pc9]:546", ip("2001:db8:67::1"), ip("2001:db8:99::1"), ip("2001:db8:98::1"),
		solicit, []byte{relayForward, 0, 0, 0}, func(b []byte) []byte { b[0] = relayReply; b[bytes.Index(b, solicit)] = 2; return b }, 2},
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

// TestRelay has a host at lan9, a server at up9, and a hostile host at bad9, who has the
// address of the server as well.
func TestRelay(t *testing.T) {
	testutil.RequireNamespace(t)
	for _, x := range []struct {
		name          string
		hosts, server string // instances
		all           bool   // hosts are everywhere, also where the server is
	}{
		{name: "default"}, {name: "hosts everywhere", all: true},
		{name: "instance", hosts: "relayed", server: "relayed"}, {name: "instance, hosts everywhere", hosts: "relayed", server: "relayed", all: true},
		{name: "server elsewhere", hosts: "relayed"}, {name: "hosts elsewhere", server: "relayed"},
	} {
		t.Run(x.name, func(t *testing.T) {
			k := netif.Kernel{}
			if err := k.CreateInstance("relayed"); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = k.Delete(vrf.Device("relayed")) })
			cable(t, "lan9", x.hosts, []string{"10.99.0.1/24", "2001:db8:99::1/64"}, "pc9", "pc", []string{"10.99.0.50/24", "fe80::9/64"})
			cable(t, "up9", x.server, []string{"198.51.100.1/24", "2001:db8:67::1/64"}, "srv9", "srv", []string{"198.51.100.67/24", "198.51.100.68/24", "2001:db8:67::67/64", "2001:db8:67::68/64"})
			cable(t, "bad9", x.server, []string{"10.98.0.1/24", "2001:db8:98::1/64"}, "evil9", "evil", []string{"10.98.0.50/24", "198.51.100.67/32", "2001:db8:98::50/64", "2001:db8:67::67/128"})
			log := slog.New(slog.DiscardHandler)
			a := &Agent{Log: log, Parts: &supervise.Supervisor{Log: log}}
			defer a.Configure(nil)
			for name, f := range families {
				t.Run(name, func(t *testing.T) {
					relays := []Relay{{"lan9", x.hosts, []netip.Addr{ip(f.host)}, x.server, f.source, f.lan}, {"bad9", x.server, []netip.Addr{ip(f.host)}, x.server, f.source, f.other}}
					if x.all {
						relays = append(relays, Relay{"up9", x.server, []netip.Addr{ip(f.host)}, x.server, f.source, f.source})
					}
					a.Configure(relays)
					exchange(t, a, f)
				})
			}
		})
	}
}

// numbered replaces the name of an interface, as Go remembers the number of the last one
// that had it.
func numbered(t *testing.T, address string) string {
	t.Helper()
	before, rest, ok := strings.Cut(address, "%")
	if !ok {
		return address
	}
	name, after, _ := strings.Cut(rest, "]")
	i, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return before + "%" + strconv.Itoa(i.Index) + "]" + after
}

func port(v6 bool) uint16 {
	if v6 {
		return server6
	}
	return server4
}

// limit is for what has to happen. It only matters if it does not.
const limit = 20 * time.Second

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(limit); !f(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not in time: %s", what)
		}
	}
}

func exchange(t *testing.T, a *Agent, f family4or6) {
	v6 := f.source.Is6()
	host, server := socket(t, f.network, numbered(t, f.client), "pc9"), socket(t, f.network, netip.AddrPortFrom(ip(f.host), port(v6)).String(), "srv9")
	status := func() Status {
		l := a.Status()
		return l[slices.IndexFunc(l, func(s Status) bool { return s.Interface == "lan9" })]
	}
	to := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(numbered(t, f.servers)))
	var b []byte
	var from netip.AddrPort
	var err error
	for range 50 { // hosts repeat what gets no answer
		if _, err = host.WriteTo(f.request, to); err != nil {
			t.Fatal(err)
		}
		if b, from, err = read(server, 200*time.Millisecond); err == nil {
			break
		}
	}
	if err != nil || from.Addr().Unmap() != f.source {
		t.Fatalf("server got % x from %v, %v", b, from, err)
	}
	for range 3 {
		if _, err := server.WriteToUDPAddrPort(f.answer(bytes.Clone(b)), from); err != nil {
			t.Fatal(err)
		}
		if b, _, err := read(host, limit); err != nil || b[0] != f.want {
			t.Errorf("host got % x, %v", b, err)
		}
	}
	if _, err := host.WriteTo(f.foreign, to); err != nil {
		t.Fatal(err)
	}
	// The relay counts what it has sent after that has arrived.
	eventually(t, "the message of another relay is dropped", func() bool { s := status(); return s.Dropped > 0 && s.Replies > 2 })
	for { // what the host has repeated may still be on its way
		got, _, err := read(server, 200*time.Millisecond)
		if err != nil {
			break
		}
		if !bytes.Equal(got, b) {
			t.Errorf("server got the message of another relay: % x", got)
		}
	}
	if s := status(); s.Interface != "lan9" || s.Requests == 0 || s.Replies != 3 || s.Dropped != 1 {
		t.Errorf("%+v", s)
	}

	silent := func(what string) {
		t.Helper()
		if b, _, err := read(host, 200*time.Millisecond); err == nil {
			t.Errorf("host got the answer of %s: % x", what, b)
		}
	}
	stranger := socket(t, f.network, netip.AddrPortFrom(ip(f.host).Next(), port(v6)).String(), "srv9")
	if _, err := stranger.WriteToUDPAddrPort(f.answer(bytes.Clone(b)), from); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the stranger is counted", func() bool { return status().Dropped == 2 })
	silent("a stranger")

	// With the address of the server, from another side, to all that may listen.
	link, err := netlink.LinkByName("evil9")
	if err != nil {
		t.Fatal(err)
	}
	table, _ := netlink.LinkByName(vrf.Device("evil"))
	route := &netlink.Route{LinkIndex: link.Attrs().Index, Table: int(table.(*netlink.Vrf).Table), Dst: &net.IPNet{IP: f.source.AsSlice(), Mask: net.CIDRMask(f.source.BitLen(), f.source.BitLen())}, Gw: f.other.AsSlice()}
	if err := netlink.RouteReplace(route); err != nil {
		t.Fatal(err)
	}
	evil := socket(t, f.network, netip.AddrPortFrom(ip(f.host), port(v6)).String(), "evil9")
	before := status().Dropped
	targets := []netip.AddrPort{netip.AddrPortFrom(f.source, port(v6)), netip.AddrPortFrom(f.other, port(v6)), netip.MustParseAddrPort("255.255.255.255:67")}
	if v6 {
		targets[2] = netip.MustParseAddrPort(numbered(t, "[ff02::1:2%evil9]:547"))
	}
	for _, to := range targets {
		if _, err := evil.WriteToUDPAddrPort(f.answer(bytes.Clone(b)), to); err != nil {
			t.Fatal(err)
		}
		silent("a host that plays the server, sent to " + to.String())
	}
	// Otherwise nothing was tested.
	eventually(t, "the hostile answer arrives", func() bool { return status().Dropped > before })
	silent("a host that plays the server")
}

// TestUnreachable: what cannot be sent is no request.
func TestUnreachable(t *testing.T) {
	log := &strings.Builder{}
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	r := &relay{Relay: Relay{Interface: "eth1", Servers: []netip.Addr{ip("127.0.0.9")}, Source: ip("203.0.113.9")}}
	a := &Agent{Log: slog.New(slog.NewTextHandler(log, nil)), relays: []*relay{r}, up: map[side]net.PacketConn{{}: c}}
	for range 3 {
		a.ask(r, discover)
	}
	if s := a.Status()[0]; s.Failed != 3 || s.Requests != 0 || strings.Count(log.String(), "cannot ask") != 1 {
		t.Errorf("%+v\n%s", s, log)
	}
}
