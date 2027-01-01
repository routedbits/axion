package netif

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/internal/vrf"
)

// TestRoutedHere: the kernel knows the own addresses of all instances, also without a list.
func TestRoutedHere(t *testing.T) {
	testutil.RequireNamespace(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := Kernel{}
	check(k.CreateInstance("own"))
	t.Cleanup(func() { _ = k.Delete(vrf.Device("own")) })
	for name, addresses := range map[string][]string{"dum77": {"10.9.77.1/24", "2001:db8:77::1/64"}, "dum78": {"10.9.76.1/24", "2001:db8:76::1/64"}} {
		check(k.Create(name, Dummy))
		t.Cleanup(func() { _ = k.Delete(name) })
		if name == "dum78" {
			check(k.SetInstance(name, "own"))
		}
		check(k.SetUp(name, true))
		for _, a := range addresses {
			check(k.AddAddress(name, netip.MustParsePrefix(a)))
		}
	}
	// The kernel takes its time to add the routes of IPv6 addresses.
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		a, _ := routedHere(netip.MustParseAddr("2001:db8:77::1"))
		if b, _ := routedHere(netip.MustParseAddr("2001:db8:76::1")); a && b {
			break
		}
	}
	for address, want := range map[string]bool{
		"10.9.77.1": true, "2001:db8:77::1": true, "10.9.76.1": true, "2001:db8:76::1": true,
		"10.9.77.2": false, "2001:db8:77::2": false, "10.9.76.2": false, "2001:db8:76::2": false, "198.51.100.1": false, "2001:db8:ffff::1": false,
	} {
		for what, f := range map[string]func(netip.Addr) (bool, error){"own": Own, "routed here": routedHere} {
			if got, err := f(netip.MustParseAddr(address)); got != want || err != nil {
				t.Errorf("%s: %s is %v, %v", address, what, got, err)
			}
		}
	}
	// Others are not ours either if they are discarded, and while instances come and go.
	_, all, _ := net.ParseCIDR("198.51.100.0/24")
	check(netlink.RouteAdd(&netlink.Route{Dst: all, Type: unix.RTN_BLACKHOLE}))
	t.Cleanup(func() { _ = netlink.RouteDel(&netlink.Route{Dst: all, Type: unix.RTN_BLACKHOLE}) })
	var done atomic.Bool
	var changes sync.WaitGroup
	changes.Go(func() {
		for !done.Load() {
			_ = k.CreateInstance("brief")
			_ = k.Delete(vrf.Device("brief"))
		}
	})
	for start := time.Now(); time.Since(start) < time.Second; {
		if got, err := Own(netip.MustParseAddr("198.51.100.1")); got || err != nil {
			t.Errorf("discarded, during changes: %v, %v", got, err)
			break
		}
	}
	done.Store(true)
	changes.Wait()
}
