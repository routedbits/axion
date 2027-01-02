package nat64

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/nat64"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/testutil"
)

// wire is one end of a cable. The router has the other one.
type wire struct {
	t    *testing.T
	fd   int
	peer net.HardwareAddr
}

func plug(t *testing.T, device, router string) wire {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	here, err := net.InterfaceByName(device)
	check(err)
	there, err := net.InterfaceByName(router)
	check(err)
	const all = unix.ETH_P_ALL>>8 | unix.ETH_P_ALL&0xff<<8
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, all)
	check(err)
	t.Cleanup(func() { _ = unix.Close(fd) })
	check(unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: all, Ifindex: here.Index}))
	check(unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 150000}))
	return wire{t, fd, there.HardwareAddr}
}

// send has the text in it, by which the packet is found again.
func (w wire) send(from, to, text string) {
	w.t.Helper()
	frame := testutil.Frame(w.peer, netip.MustParseAddrPort(from), netip.MustParseAddrPort(to), []byte(text))
	if _, err := unix.Write(w.fd, frame); err != nil {
		w.t.Fatal(err)
	}
}

// gets returns source and destination of the UDP packet over IPv4 with this text, if it comes.
func (w wire) gets(text string) (from, to netip.AddrPort, ok bool) {
	b := make([]byte, 2000)
	for {
		n, a, err := unix.Recvfrom(w.fd, b, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return from, to, false
		}
		if l, is := a.(*unix.SockaddrLinklayer); is && l.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		if p := b[:n]; n >= 42 && p[12] == 8 && p[13] == 0 && p[23] == unix.IPPROTO_UDP && string(p[42:n]) == text {
			return netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[26:30])), binary.BigEndian.Uint16(p[34:])),
				netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[30:34])), binary.BigEndian.Uint16(p[36:])), true
		}
	}
}

// TestRules sends packets through the rules, without the programs: clients already have their
// inside address.
//
//	clients 240.0.0.x -- nat64, nat64-v4 -- rules -- eth91 192.0.2.1 -- eth92, the internet
func TestRules(t *testing.T) {
	testutil.RequireNamespace(t)
	if b, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); string(b) != "1\n" {
		t.Skip("this network does not forward")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := netif.Kernel{}
	a := netlink.NewLinkAttrs()
	a.Name = "eth91"
	check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: a, PeerName: "eth92"}))
	defer func() { check(k.Delete("eth91")) }()
	check(errors.Join(k.SetUp("eth91", true), k.SetUp("eth92", true),
		k.AddAddress("eth91", netip.MustParsePrefix("192.0.2.1/24")), k.AddAddress("eth91", netip.MustParsePrefix("2001:db8:91::1/128"))))
	outer, err := netlink.LinkByName("eth91")
	check(err)
	peer, err := net.InterfaceByName("eth92")
	check(err)
	check(netlink.NeighAdd(&netlink.Neigh{LinkIndex: outer.Attrs().Index, State: netlink.NUD_PERMANENT, IP: net.IPv4(192, 0, 2, 2), HardwareAddr: peer.HardwareAddr}))
	route := func(p string) {
		t.Helper()
		_, dst, err := net.ParseCIDR(p)
		check(err)
		check(netlink.RouteAdd(&netlink.Route{LinkIndex: outer.Attrs().Index, Dst: dst, Gw: net.IPv4(192, 0, 2, 2)}))
	}
	route("198.51.100.0/24")
	route("203.0.113.0/24") // the pool as well: nobody has written the route with discard

	// Counting connections takes a module, which the machine must have already.
	_, err = os.Stat("/sys/module/nft_connlimit")
	counts := err == nil
	f := New(func(ctx context.Context, in string, args ...string) ([]byte, error) {
		if !counts {
			in = strings.ReplaceAll(in, " ct count 3 }", " }")
		}
		return nft.Exec(ctx, in, args...)
	}, k.SetTranslation, &translator{})
	defer func() { check(f.Apply(context.Background(), parse(t, ""))) }()
	check(f.Apply(t.Context(), parse(t, `nat { nat64 { from source-address 2001:db8:91::/64; then address 203.0.113.64; maximum-clients 1; maximum-sessions 3; } }`)))
	clients, internet := plug(t, nat64.Device, nat64.DeviceV4), plug(t, "eth92", "eth91")

	nothing := func(w wire, what, text string) {
		t.Helper()
		if from, to, ok := w.gets(text); ok {
			t.Errorf("%s: %s to %s has passed", what, from, to)
		}
	}

	clients.send("240.0.0.5:5000", "198.51.100.7:53", "out")
	from, to, ok := internet.gets("out")
	if !ok || from.Addr().String() != "203.0.113.64" || from.Port() < 1024 || from.Port() > 32767 || to.String() != "198.51.100.7:53" {
		t.Fatalf("a client comes from %v to %v, %v", from, to, ok)
	}
	internet.send("198.51.100.7:53", from.String(), "answer")
	if _, to, ok := clients.gets("answer"); !ok || to.String() != "240.0.0.5:5000" {
		t.Errorf("the answer went to %v, %v", to, ok)
	}
	nothing(clients, "what is not translated goes round in circles", "answer")

	// From the internet, without a session.
	internet.send("198.51.100.8:53", from.String(), "other")
	nothing(clients, "another server on the port of a client", "other")
	internet.send("198.51.100.7:53", "203.0.113.64:40000", "unused")
	nothing(internet, "a packet to an unused port goes round in circles", "unused")
	internet.send("198.51.100.7:53", "240.0.0.5:5000", "inside")
	nothing(clients, "the inside address from outside", "inside")

	// As somebody else.
	internet.send("240.0.0.9:5000", "198.51.100.7:53", "spoofed")
	nothing(internet, "an inside address as the source, from outside", "spoofed")
	service, err := net.ListenPacket("udp4", "192.0.2.1:5391")
	check(err)
	defer func() { _ = service.Close() }()
	hears := func(want string) {
		t.Helper()
		check(service.SetReadDeadline(time.Now().Add(300 * time.Millisecond)))
		b := make([]byte, 100)
		n, from, err := service.ReadFrom(b)
		if got := string(b[:n]); got != want {
			t.Errorf("the router itself got %q from %v (%v), want %q", got, from, err, want)
		}
	}
	internet.send("192.0.2.2:5000", "192.0.2.1:5391", "neighbor")
	hears("neighbor")
	clients.send("240.0.0.5:5000", "192.0.2.1:5391", "client")
	hears("")
	internet.send("240.0.0.9:5000", "192.0.2.1:5391", "spoofed")
	hears("")

	// Of IPv6, only the clients may use it.
	outgoing := plug(t, nat64.DeviceV4, nat64.Device)
	for source, allowed := range map[string]bool{"2001:db8:91::1": true, "2001:db8:92::1": false} {
		if !allowed {
			check(k.AddAddress("eth91", netip.MustParsePrefix(source+"/128")))
		}
		c, err := (&net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(source)}}).Dial("udp", "[64:ff9b::198.51.100.7]:53")
		for end := time.Now().Add(5 * time.Second); err != nil && time.Now().Before(end); { // IPv6 addresses take a moment
			time.Sleep(100 * time.Millisecond)
			c, err = (&net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(source)}}).Dial("udp", "[64:ff9b::198.51.100.7]:53")
		}
		check(err)
		_, _ = c.Write([]byte("v6 " + source))
		check(c.Close())
		got := false
		b := make([]byte, 2000)
		for {
			n, _, err := unix.Recvfrom(outgoing.fd, b, 0)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				break
			}
			got = got || strings.Contains(string(b[:n]), "v6 "+source)
		}
		if got != allowed {
			t.Errorf("%s may use it: %v, want %v", source, got, allowed)
		}
	}

	// A route of somebody else for a part of the inside addresses does not take the answers.
	route("240.0.0.5/32")
	internet.send("198.51.100.7:53", from.String(), "taken")
	nothing(internet, "an answer on another way", "taken")

	if s, err := f.State(t.Context()); err != nil || s.Destinations != 1 || s.Sources != 1 || s.Unsolicited < 5 {
		t.Errorf("%+v, %v", s, err)
	}

	if !counts {
		t.Log("the module to count connections is not loaded, so their limit is not tested")
		return
	}
	sessions := func(client, name string) (n int) {
		for i := range 5 {
			text := name + string(rune('0'+i))
			clients.send(netip.AddrPortFrom(netip.MustParseAddr(client), uint16(6000+i)).String(), "198.51.100.7:53", text)
			if _, _, ok := internet.gets(text); ok {
				n++
			}
		}
		return n
	}
	if n := sessions("240.0.0.6", "a"); n != 3 {
		t.Errorf("a client has %d sessions", n)
	}
	// The table of clients is full now. Those who do not fit must not be without a limit.
	if n := sessions("240.0.0.7", "b") + sessions("240.0.0.8", "c"); n != 0 {
		t.Errorf("others have %d sessions, without a limit", n)
	}
	if s, err := f.State(t.Context()); err != nil || s.Excess != 12 {
		t.Errorf("%+v, %v", s, err)
	}
}
