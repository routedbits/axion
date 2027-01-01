package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestStatus follows a station through its states: what users see if it does not work, if it
// does, after they have reset it, and if it takes nothing.
func TestStatus(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := netip.MustParseAddrPort(l.Addr().String())
	_ = l.Close() // nobody is there yet
	s := Station{Name: "a", Address: address}
	r := &Relay{Log: slog.New(slog.DiscardHandler)}
	defer r.Configure(nil)
	r.Configure([]Target{
		{Station: s, Host: "127.0.0.1", Monitor: []string{"post-policy"}, BufferLimit: 64},
		{Station: Station{Name: "b", Address: netip.AddrPortFrom(netip.Addr{}, 11019)}, Host: "bmp.example.net"},
	})
	wait := func(what string, ok func(Status) bool) Status {
		t.Helper()
		var x Status
		for range 400 {
			if x = r.Status()[0]; ok(x) {
				return x
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("%s: %+v", what, x)
		return x
	}

	x := wait("nobody listens", func(x Status) bool { return x.State == Waiting })
	if x.LastError != "connection refused" || x.Failed != 1 || x.Connections != 0 || x.NextAttempt == nil || time.Until(*x.NextAttempt) > retryMin || x.LastErrorAt == nil || x.BufferLimit != 64<<20 {
		t.Errorf("nobody listens: %+v", x)
	}
	if y := r.Status()[1]; y.Name != "b" || y.State != Unresolved || y.Address != "" || y.Port != 11019 || y.Host != "bmp.example.net" {
		t.Errorf("without an address: %+v", y)
	}

	if l, err = net.Listen("tcp", address.String()); err != nil {
		t.Skip("the port is in use by now")
	}
	defer func() { _ = l.Close() }()
	clear := func() {
		t.Helper()
		if err := r.Clear("a"); err != nil {
			t.Fatal(err)
		}
	}
	accept := func() net.Conn {
		t.Helper()
		_ = l.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second)) // sooner than the next attempt
		c, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	bird := func() net.Conn {
		t.Helper()
		for range 100 {
			if c, err := net.Dial("tcp", netip.AddrPortFrom(s.Listen(), Port).String()); err == nil {
				t.Cleanup(func() { _ = c.Close() }) // also keeps it from being collected, which would close it
				return c
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("the relay does not listen")
		return nil
	}

	clear() // does not wait for the next attempt
	station := accept()
	if x = wait("connected to the station only", func(x Status) bool { return x.State == Starting }); x.Sent != 0 || x.LastSent != nil {
		t.Errorf("nothing was sent yet: %+v", x)
	}
	b := bird()
	_, _ = b.Write([]byte("hello"))
	if _, err := io.ReadFull(station, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	x = wait("connected", func(x Status) bool { return x.State == Connected && x.Sent == 5 })
	if x.Connections != 1 || x.Failed != 0 || x.NextAttempt != nil || x.LastSent == nil || x.Remote != address.String() || x.Local != station.RemoteAddr().String() || x.LastError != "connection refused" {
		t.Errorf("connected: %+v", x)
	}

	clear()
	if _, err := station.Read(make([]byte, 1)); err == nil {
		t.Error("the connection is still there")
	}
	station = accept()
	bird()
	x = wait("connected again", func(x Status) bool { return x.State == Connected })
	if x.LastError != errCleared.Error() || x.Connections != 2 {
		t.Errorf("connected again: %+v", x)
	}

	_ = station.Close()
	x = wait("the station has left", func(x Status) bool { return x.State == Waiting })
	if x.LastError != errStation.Error() || x.Failed != 0 || x.Remote != "" {
		t.Errorf("the station has left: %+v", x)
	}

	// A station that takes nothing. BIRD gives up, and comes again.
	clear()
	station = accept()
	defer func() { _ = station.Close() }()
	b = bird()
	_ = b.SetWriteDeadline(time.Now().Add(time.Second))
	for err = nil; err == nil; {
		_, err = b.Write(make([]byte, 1<<20))
	}
	wait("a slow station", func(x Status) bool { return x.Queued > 0 })
	_ = b.Close()
	again, err := net.Dial("tcp", netip.AddrPortFrom(s.Listen(), Port).String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = again.Close() }()
	x = wait("too slow", func(x Status) bool { return x.State == Waiting })
	if x.LastError != errSlow.Error() {
		t.Errorf("too slow: %+v", x)
	}

	if err := r.Clear("c"); !errors.Is(err, ErrUnknown) {
		t.Errorf("an unknown station: %v", err)
	}
	if err := r.Clear("b"); !errors.Is(err, ErrUnresolved) {
		t.Errorf("a station without an address: %v", err)
	}
}

// TestErrorsOfBIRD: a user must not look for them at the station.
func TestErrorsOfBIRD(t *testing.T) {
	for _, err := range []error{syscall.ECONNREFUSED, context.DeadlineExceeded} {
		if got := plain(fmt.Errorf("%w: %w", errSessions, err)); got.Error() != "find the instance of a neighbor: "+err.Error() {
			t.Errorf("%v became %q", err, got)
		}
	}
}

// TestNoLocalAddress: local-address is only to blame if there is one.
func TestNoLocalAddress(t *testing.T) {
	for local, want := range map[string]string{"203.0.113.77": "local-address is not", "": "no address to connect from"} {
		s := Station{Name: "a", Address: netip.MustParseAddrPort("127.0.0.1:9")}
		err := plain(syscall.EADDRNOTAVAIL)
		if local != "" {
			s.Local = netip.MustParseAddr(local)
			err = (&Relay{}).connect(t.Context(), s, &link{}, slog.New(slog.DiscardHandler), func() {})
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("with local-address %q: %v", local, err)
		}
	}
}
