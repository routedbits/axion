package relay

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/internal/vrf"
)

func TestListenAddress(t *testing.T) {
	s := Station{Name: "a", Instance: "mgmt", Address: netip.MustParseAddrPort("192.0.2.1:11019")}
	if a := s.Listen(); !a.IsLoopback() || a == netip.MustParseAddr("127.0.0.1") || a != s.Listen() {
		t.Errorf("address %v", a)
	}
	moved := s
	moved.Address = netip.MustParseAddrPort("192.0.2.2:11019")
	if s.Listen() == moved.Listen() {
		t.Error("another destination has the same address")
	}
}

func TestRelay(t *testing.T) {
	testutil.RequireNamespace(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := netif.Kernel{}
	must(k.CreateInstance("bmp"))
	t.Cleanup(func() { _ = k.Delete("vrf-bmp") })
	must(k.Create("bmp0", netif.Dummy))
	t.Cleanup(func() { _ = k.Delete("bmp0") })
	must(k.SetInstance("bmp0", "bmp"))
	must(k.AddAddress("bmp0", netip.MustParsePrefix("10.97.0.1/24")))
	must(k.AddAddress("bmp0", netip.MustParsePrefix("10.97.0.2/24")))
	must(k.SetUp("bmp0", true))
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error { return outbound.Bind(c, vrf.Device("bmp")) }}
	l, err := lc.Listen(t.Context(), "tcp", "10.97.0.1:0")
	must(err)
	defer func() { _ = l.Close() }()

	s := Station{Name: "a", Instance: "bmp", Address: netip.MustParseAddrPort(l.Addr().String()), Local: netip.MustParseAddr("10.97.0.2")}
	address := netip.AddrPortFrom(s.Listen(), Port).String()
	dial := func() (net.Conn, error) { return net.DialTimeout("tcp", address, time.Second) }
	eventually := func() net.Conn {
		t.Helper()
		for range 200 {
			if c, err := dial(); err == nil {
				return c
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("the relay does not listen")
		return nil
	}
	r := &Relay{Log: slog.New(slog.DiscardHandler)}
	defer r.Configure(nil)

	// Without the station, BIRD must not believe that there is a connection.
	dead := s
	dead.Address = netip.MustParseAddrPort("10.97.0.1:1")
	r.Configure([]Target{{Station: dead}})
	time.Sleep(300 * time.Millisecond)
	if c, err := net.Dial("tcp", netip.AddrPortFrom(dead.Listen(), Port).String()); err == nil {
		_ = c.Close()
		t.Error("accepts connections without a station")
	}

	r.Configure([]Target{{Station: s}})
	bird := eventually()
	station, err := l.Accept()
	must(err)
	if from := station.RemoteAddr().(*net.TCPAddr).IP.String(); from != "10.97.0.2" {
		t.Errorf("came from %s", from)
	}
	_, err = bird.Write([]byte("hello"))
	must(err)
	b := make([]byte, 5)
	if _, err := io.ReadFull(station, b); err != nil || string(b) != "hello" {
		t.Errorf("%q, %v", b, err)
	}
	r.Configure([]Target{{Station: s}}) // nothing changes
	if _, err = bird.Write([]byte("again")); err != nil {
		t.Error(err)
	}
	if _, err := io.ReadFull(station, b); err != nil || string(b) != "again" {
		t.Errorf("%q, %v", b, err)
	}

	// BIRD finds out when the station goes away, and it can come back.
	_ = station.Close()
	_ = bird.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := bird.Read(b); !errors.Is(err, io.EOF) {
		t.Errorf("BIRD's connection: %v", err)
	}
	bird = eventually()
	station, err = l.Accept()
	must(err)

	// And the station when BIRD goes away.
	_ = bird.Close()
	_ = station.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := station.Read(b); !errors.Is(err, io.EOF) {
		t.Errorf("the station's connection: %v", err)
	}
	r.Configure(nil)
	if _, err := dial(); err == nil {
		t.Error("still listens")
	}
}
