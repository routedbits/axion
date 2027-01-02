package firewall

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/speedtest"
	"github.com/routedbits/axion/internal/testutil"
)

// TestSpeedServerFromElsewhere: without the control plane protection nothing tracks
// connections, so the parts of IPv6 packets arrive one by one.
func TestSpeedServerFromElsewhere(t *testing.T) {
	testutil.RequireNamespace(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := netif.Kernel{}
	a := netlink.NewLinkAttrs()
	a.Name = "eth77"
	check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: a, PeerName: "eth78"}))
	defer func() { check(k.Delete("eth77")) }()
	check(k.SetUp("eth77", true))
	check(k.SetUp("eth78", true))
	check(k.AddAddress("eth77", netip.MustParsePrefix("2001:db8:77::1/64")))
	router, err := netlink.LinkByName("eth77")
	check(err)
	hosts, err := netlink.LinkByName("eth78")
	check(err)

	f := New(nft.Exec)
	check(f.Apply(t.Context(), parse(t, "system { services { speed-test { allow 2001:db8:77::2/128; } } } firewall { control-plane { disable; } }")))
	defer func() { check(f.Apply(t.Context(), parse(t, ""))) }()
	server, err := net.ListenPacket("udp", "[2001:db8:77::1]:5201")
	for end := time.Now().Add(5 * time.Second); err != nil && time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		server, err = net.ListenPacket("udp", "[2001:db8:77::1]:5201") // once the address is checked
	}
	check(err)
	defer func() { _ = server.Close() }()

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	check(err)
	defer func() { _ = unix.Close(fd) }()
	send := func(b []byte) {
		t.Helper()
		check(unix.Sendto(fd, b, 0, &unix.SockaddrLinklayer{Protocol: 0xdd86, Ifindex: hosts.Attrs().Index}))
	}
	frame := func(from, text string) []byte {
		return testutil.Frame(router.Attrs().HardwareAddr, netip.AddrPortFrom(netip.MustParseAddr(from), 4444), netip.MustParseAddrPort("[2001:db8:77::1]:5201"), []byte(text))
	}
	// parts hides UDP behind two headers without meaning, the second one in another part.
	parts := func(b []byte) {
		const options, fragment, udp, more = 60, 44, 17, 1
		for i, data := range [][]byte{{options, 0, 1, 4, 0, 0, 0, 0}, slices.Concat([]byte{udp, 0, 1, 4, 0, 0, 0, 0}, b[54:])} {
			p := slices.Concat(b[:54], []byte{options, 0, 0, []byte{more, 8}[i], 0, 0, 0, 77}, data)
			binary.BigEndian.PutUint16(p[18:], uint16(len(p)-54))
			p[20] = fragment
			send(p)
		}
	}
	send(frame("2001:db8:77::3", "stranger"))
	parts(frame("2001:db8:77::3", "stranger in parts"))
	send(frame("2001:db8:77::2", "friend"))
	b := make([]byte, 100)
	for {
		check(server.SetReadDeadline(time.Now().Add(3 * time.Second)))
		n, _, err := server.ReadFrom(b)
		check(err)
		if string(b[:n]) == "friend" {
			return
		}
		t.Errorf("accepted: %s", b[:n])
	}
}

// TestProtects: after a failure nobody knows which rules the kernel has.
func TestProtects(t *testing.T) {
	var fails error
	f := New(func(context.Context, string, ...string) ([]byte, error) { return nil, fails })
	held := 0
	f.HoldSpeedTest = func(*speedtest.ServerOptions) { held++ }
	c := parse(t, "system { services { speed-test { allow 192.0.2.0/24; } } }")
	o := &speedtest.ServerOptions{Port: speedtest.DefaultPort, MaxDuration: speedtest.MaxDuration}
	if err := f.Apply(t.Context(), c); err != nil || !f.Protects(o) || f.Protects(nil) || held != 1 {
		t.Errorf("%v, held %d times", err, held)
	}
	fails = errors.New("killed")
	other := parse(t, "system { services { speed-test { allow 198.51.100.0/24; } } }")
	if err := f.Apply(t.Context(), other); err == nil || f.Protects(o) {
		t.Errorf("after a failure: %v", err)
	}
}
