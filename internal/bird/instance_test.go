package bird

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/testutil"
)

// TestServersInAnInstance: BIRD connects to RPKI servers from the instance it
// is told, and not from another one. It does not do so for BMP, which is why
// there is package relay.
func TestServersInAnInstance(t *testing.T) {
	testutil.RequireNamespace(t)
	k := netif.Kernel{}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(k.CreateInstance("servers"))
	t.Cleanup(func() { _ = k.Delete("vrf-servers") })
	must(k.Create("srv0", netif.Dummy))
	t.Cleanup(func() { _ = k.Delete("srv0") })
	must(k.SetInstance("srv0", "servers"))
	must(k.AddAddress("srv0", netip.MustParsePrefix("10.98.0.1/24")))
	must(k.SetUp("srv0", true))

	listen := func() (port int, connected chan bool) {
		lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error { return outbound.Bind(c, "vrf-servers") }}
		l, err := lc.Listen(t.Context(), "tcp", "10.98.0.1:0")
		must(err)
		t.Cleanup(func() { _ = l.Close() })
		connected = make(chan bool, 100)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				connected <- true
			}
		}()
		return l.Addr().(*net.TCPAddr).Port, connected
	}
	config := func(instance string, bmp, rpki int) string {
		return fmt.Sprintf(`router id 1.1.1.1; roa4 table r4; protocol device {}
protocol bmp bmp_x { vrf %[1]s; station address ip 10.98.0.1 port %[2]d; monitoring rib in post_policy; }
protocol rpki rpki_x { vrf %[1]s; roa4 { table r4; }; remote 10.98.0.1 port %[3]d; retry 1; }`, instance, bmp, rpki)
	}
	bmp, bmpConnected := listen()
	rpki, rpkiConnected := listen()
	t.Run("inside", func(t *testing.T) {
		start(t, config(`"vrf-servers"`, bmp, rpki))
		select {
		case <-rpkiConnected:
		case <-time.After(20 * time.Second):
			t.Error("RPKI does not connect")
		}
		select {
		case <-bmpConnected:
			t.Error("BIRD has learned to use the instance for BMP: remove the relay")
		case <-time.After(3 * time.Second):
		}
	})
	bmp, bmpConnected = listen()
	rpki, rpkiConnected = listen()
	t.Run("outside", func(t *testing.T) {
		start(t, config("default", bmp, rpki))
		select {
		case <-bmpConnected:
			t.Error("BMP left the default instance")
		case <-rpkiConnected:
			t.Error("RPKI left the default instance")
		case <-time.After(5 * time.Second):
		}
	})
}
