package api

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/testutil"
)

func TestTunnelSources(t *testing.T) {
	c := testutil.Config(t, interfaces.Feature{}.Schema(), `interfaces { wg0 { wireguard { local-address [ 192.0.2.1 2001:db8::9 ]; } } wg1 { wireguard { listen-port 1; } } }`)
	l := []netif.TunnelStatus{{Name: "wg1"}, {Name: "wg0"}}
	address := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}
	v6 := []netip.Prefix{netip.MustParsePrefix("2001:db8::9/64")}
	addOuter(l, []netif.Link{{Name: "eth0", Addresses: address}, {Name: "eth1", Instance: "red", Addresses: v6}, {Name: "wg0", Up: true}}, c)
	want := []netif.TunnelSource{{Address: address[0].Addr()}, {Address: v6[0].Addr(), Missing: true}}
	if l[0].Sources != nil || !reflect.DeepEqual(l[1].Sources, want) || l[0].Up || !l[1].Up {
		t.Errorf("got %+v", l)
	}
}
