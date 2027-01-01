package dhcprelay

import (
	"net/netip"
	"reflect"
	"testing"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/dhcprelay"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/routing"
	"github.com/routedbits/axion/internal/testutil"
)

const lan = `interfaces {
  eth1 { family inet { address 169.254.1.1/16; address 10.1.0.1/24; address 10.2.0.1/24; } family inet6 { address fe80::1/64; address 2001:db8:1::1/64; } unit 30 { vlan-id 30; family inet { address 10.3.0.1/24; } } }
  eth2 { family inet6 { address fe80::1/64; } } dum0 { family inet { address 192.0.2.1/32; } } }
routing-instances { red { interface eth1.30; } }
`

// Addresses from others may be any.
func TestDynamicAddress(t *testing.T) {
	c := testutil.Config(t, append(Feature{}.Schema(), interfaces.Feature{}.Schema()...), `interfaces { eth0 { family inet { dhcp; } } eth1 { family inet { address 10.1.0.1/24; } } }
protocols { dhcp-relay { interface eth1 { server 192.0.2.67; local-address 198.51.100.1; } } }`)
	testutil.WantErrors(t, Feature{}.Validate(c))
}

// Everything that hosts can be connected to may have a relay.
func TestKinds(t *testing.T) {
	c := testutil.Config(t, append(Feature{}.Schema(), interfaces.Feature{}.Schema()...), `interfaces {
  bond0 { family inet { address 10.1.0.1/24; } } bridge1 { unit 30 { vlan-id 30; family inet { address 10.2.0.1/24; } } }
  l2tp1 { family inet { address 10.3.0.1/24; } } vxlan10 { family inet { address 10.4.0.1/24; } } }
protocols { dhcp-relay { interface bond0 { server 192.0.2.67; } interface bridge1.30 { server 192.0.2.67; }
  interface l2tp1 { server 192.0.2.67; } interface vxlan10 { server 192.0.2.67; } } }`)
	testutil.WantErrors(t, Feature{}.Validate(c))
}

func parse(t *testing.T, text string) *config.Node {
	t.Helper()
	return testutil.Config(t, append(append(Feature{}.Schema(), interfaces.Feature{}.Schema()...), routing.Feature{}.Schema()...), lan+"protocols { dhcp-relay { "+text+" } }")
}

func TestApply(t *testing.T) {
	c := parse(t, `interface eth1 { server [ 192.0.2.67 2001:db8::67 192.0.2.68 ]; }
interface eth1.30 { server 192.0.2.67; routing-instance default; local-address 192.0.2.1; }`)
	if err := (Feature{}).Validate(c); err != nil {
		t.Fatal(err)
	}
	var got []dhcprelay.Relay
	if err := (Feature{Configure: func(l []dhcprelay.Relay) { got = l }}).Apply(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr
	want := []dhcprelay.Relay{
		{Interface: "eth1", Servers: []netip.Addr{a("192.0.2.67"), a("192.0.2.68")}, Source: a("10.1.0.1"), Network: a("10.1.0.1")},
		{Interface: "eth1", Servers: []netip.Addr{a("2001:db8::67")}, Source: a("2001:db8:1::1"), Network: a("2001:db8:1::1")},
		{Interface: "eth1.30", Inside: "red", Servers: []netip.Addr{a("192.0.2.67")}, Source: a("192.0.2.1"), Network: a("10.3.0.1")},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if v4, v6 := Interfaces(c, false), Interfaces(c, true); !reflect.DeepEqual(v4, []string{"eth1", "eth1.30"}) || !reflect.DeepEqual(v6, []string{"eth1"}) {
		t.Errorf("%v %v", v4, v6)
	}
}

func TestValidate(t *testing.T) {
	for text, want := range map[string][]string{
		"interface eth9 { server 192.0.2.67; }":                                                  {"is not configured"},
		"interface dum0 { server 192.0.2.67; }":                                                  {"only ethN"},
		"interface bridge1.30 { server 192.0.2.67; }":                                            {"is not configured"},
		"interface eth1;":                                                                        {"needs 1 to 8 servers"},
		"interface eth1 { server [ 255.255.255.255 ff02::1 fe80::1 ]; }":                         {"server 255.255.255.255", "server ff02::1", "server fe80::1"},
		"interface eth2 { server [ 192.0.2.67 2001:db8::67 ]; }":                                 {"needs an IPv4 address", "needs an IPv6 address"},
		"interface eth1.30 { server 192.0.2.67; routing-instance default; }":                     {"needs an IPv4 local-address"},
		"interface eth1 { server 192.0.2.67; local-address [ 192.0.2.1 192.0.2.2 127.0.0.1 ]; }": {"local-address 127.0.0.1: has", "local-address 192.0.2.2: no interface", "local-address 127.0.0.1: no interface", "only one per address family"},
		"interface eth1 { server 192.0.2.67; routing-instance red; local-address 10.3.0.1; }":    nil,
		"interface eth1 { server 192.0.2.67; local-address [ 10.1.0.1 2001:db8:1::1 ]; }":        {"there is no IPv6 server"},
		"interface eth1 { server 192.0.2.67; routing-instance red; local-address 10.1.0.1; }":    {"no interface in the routing instance red"},
		"interface eth1 { server 192.0.2.1; }":                                                   {"is an address of this router"},
	} {
		t.Run(text, func(t *testing.T) {
			testutil.WantErrors(t, Feature{}.Validate(parse(t, text)), want...)
		})
	}
}
