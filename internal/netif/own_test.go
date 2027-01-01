package netif

import (
	"net/netip"
	"testing"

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
}
