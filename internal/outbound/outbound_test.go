package outbound

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/testutil"
)

func TestInstall(t *testing.T) {
	Install()
	SetDevice("does-not-exist")
	defer SetDevice("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hi") }))
	defer srv.Close()
	// Loopback is the same everywhere, so the local API works in any case.
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if _, err := Resolver.Dial(context.Background(), "udp", "192.0.2.1:53"); err == nil {
		t.Error("a connection ignored the device")
	}
	if net.DefaultResolver != Resolver {
		t.Error("the resolver is not installed")
	}
}

func TestConnectionsStayInTheirInstance(t *testing.T) {
	if os.Getenv("AXION_NETNS") == "" {
		t.Skip("needs a network namespace of its own")
	}
	k := netif.Kernel{}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(k.CreateInstance("mgmt"))
	defer func() { _ = k.Delete("vrf-mgmt") }()
	must(k.Create("out0", netif.Dummy))
	defer func() { _ = k.Delete("out0") }()
	must(k.SetInstance("out0", "mgmt"))
	must(k.AddAddress("out0", netip.MustParsePrefix("10.99.0.1/24")))
	must(k.SetUp("out0", true))

	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error { return Bind(c, "vrf-mgmt") }}
	l, err := lc.Listen(context.Background(), "tcp", "10.99.0.1:0")
	must(err)
	defer func() { _ = l.Close() }()
	if _, err := Dialer().Dial("tcp", l.Addr().String()); err == nil {
		t.Error("reached the instance from outside")
	}
	SetDevice("vrf-mgmt")
	defer SetDevice("")
	c, err := Dialer().Dial("tcp", l.Addr().String())
	must(err)
	_ = c.Close()

	// A connection with an instance of its own does not follow the device for
	// management, in both directions.
	if _, err := DialerIn("").Dial("tcp", l.Addr().String()); err == nil {
		t.Error("the default instance reached the management instance")
	}
	SetDevice("")
	srv := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hi") })}
	go func() { _ = srv.Serve(l) }()
	defer func() { _ = srv.Close() }()
	get := func(device string) error {
		resp, err := (&http.Client{Transport: Transport(device)}).Get("http://" + l.Addr().String())
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	must(get("vrf-mgmt"))
	if get("") == nil {
		t.Error("HTTP from the default instance reached the management instance")
	}
}

func TestElsewhere(t *testing.T) {
	for _, a := range []string{"127.0.0.1:443", "[::1]:443", "[::ffff:127.0.0.1]:443", "169.254.169.254:80", "[fe80::1%lo]:80", "0.0.0.0:443", "[::]:443", "224.0.0.1:80"} {
		if err := elsewhere(a); !errors.Is(err, ErrInternal) {
			t.Errorf("%s: %v", a, err)
		}
	}
	own, _ := net.InterfaceAddrs()
	for _, o := range own {
		if a := o.(*net.IPNet).IP.String(); !errors.Is(elsewhere(net.JoinHostPort(a, "443")), ErrInternal) {
			t.Errorf("%s is ours", a)
		}
	}
	for _, a := range []string{"192.0.2.1:443", "10.1.2.3:80", "[2001:db8::1]:443"} {
		if err := elsewhere(a); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
}

func TestServers(t *testing.T) {
	Install()
	const of = "192.0.2.1:53"
	if got := server(of); got != of {
		t.Errorf("without configuration: %s", got)
	}
	SetServers([]string{"192.0.2.2", "2001:db8::2"})
	got := map[string]bool{}
	for range 2 {
		got[server(of)] = true
	}
	if !got["192.0.2.2:53"] || !got["[2001:db8::2]:53"] {
		t.Errorf("configured: %v", got)
	}
	SetServers(nil)
	if got := server(of); got != of {
		t.Errorf("removed: %s", got)
	}
}

// TestElsewhereDuringChanges: an address of ours is known, also while others come and go. The
// kernel needs several messages for so many. One that is the last of IPv4 was missed if it moved
// from one message to the next, which depends on their number.
func TestElsewhereDuringChanges(t *testing.T) {
	testutil.RequireNamespace(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := netif.Kernel{}
	for number := 43; number <= 47; number++ {
		check(k.Create("dum79", netif.Dummy))
		check(k.SetUp("dum79", true))
		for _, a := range []string{"10.9.78.1/24", "10.9.78.2/24"} {
			check(k.AddAddress("dum79", netip.MustParsePrefix(a)))
		}
		other := func(i int) netip.Prefix {
			return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 9, 79, byte(i % number)}), 32)
		}
		for i := range number {
			check(k.AddAddress("dum79", other(i)))
		}
		var done atomic.Bool
		var changes sync.WaitGroup
		changes.Go(func() {
			for i := 0; !done.Load(); i++ {
				_ = k.DelAddress("dum79", other(i))
				time.Sleep(300 * time.Microsecond)
				_ = k.AddAddress("dum79", other(i))
				time.Sleep(300 * time.Microsecond)
			}
		})
		missed, calls := 0, 0
		for start := time.Now(); time.Since(start) < 500*time.Millisecond; calls++ {
			if err := elsewhere("10.9.78.2:443"); !errors.Is(err, ErrInternal) {
				missed++
			}
		}
		done.Store(true)
		changes.Wait()
		check(k.Delete("dum79"))
		if missed > 0 {
			t.Errorf("with %d others, it was not ours in %d of %d calls", number, missed, calls)
		}
	}
}
