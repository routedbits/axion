package interfaces

import (
	"slices"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/internal/vrf"
)

func TestAbove(t *testing.T) {
	instances := schema.NewList("routing-instances", "x", vrf.NameType, schema.NewLeafList("interface", "x", NameType))
	c := testutil.Config(t, append(Feature{}.Schema(), instances), `interfaces {
  eth0 { family inet { address 192.0.2.1/24; } unit 100 { vlan-id 100; family inet6 { address 2001:db8::1/64; } } unit 200 { vlan-tags { outer 200; inner 2; } } }
  eth1 { family inet { address 192.0.2.1/24; } }
  eth10 { family inet { address 198.51.100.1/24; } }
  dum0 { family inet { address 203.0.113.1/32; } }
  gre1 { family inet { address 10.0.1.1/30; } tunnel { remote-address 192.0.2.2; local-address 192.0.2.1; } }
  gre2 { tunnel { remote-address 192.0.2.2; local-address 203.0.113.1; } }
  gre3 { tunnel { remote-address 192.0.2.2; local-address 192.0.2.1; routing-instance red; } }
  vxlan1 { vxlan { vni 1; remote-address 10.0.1.2; local-interface gre1; } unit 5 { vlan-id 5; } }
  wg0 { wireguard { private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=; local-address 2001:db8::1; } }
  wg1 { wireguard { private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=; } }
  bridge0 { bridge { member eth2; } }
  eth4 { family inet { address 192.0.2.4/24; } unit 5 { vlan-id 5; } unit 6 { vlan-id 6; } unit 7 { vlan-id 7; } }
  vxlan4 { vxlan { vni 4; remote-address 192.0.2.2; local-address 192.0.2.4; } }
  eth5 { disable; }
  bridge1 { family inet { address 198.51.100.9/24; } bridge { member eth4.5; member vxlan4; } }
  bridge2 { bridge { member eth4.6; member eth5; } }
  bridge3 { bridge { member eth4.7; member eth6; } }
  gre4 { tunnel { remote-address 192.0.2.2; local-address 198.51.100.9; } }
  bond0 { bundle { member eth3; } }
}
routing-instances { red { interface eth1; } }`)
	for name, want := range map[string]string{
		"eth0":     "eth0 eth0.100 eth0.200 gre1 vxlan1 vxlan1.5 wg0",
		"eth0.100": "eth0.100 wg0", "eth1": "eth1 gre3", "dum0": "dum0 gre2", "eth10": "eth10",
		"eth4": "bridge1 bridge2 eth4 eth4.5 eth4.6 eth4.7 gre4 vxlan4", "eth4.5": "eth4.5",
	} {
		got := Above(c, name)
		slices.Sort(got)
		if s := strings.Join(got, " "); s != want {
			t.Errorf("%s: %s, want %s", name, s, want)
		}
	}
	for name, want := range map[string]string{"eth0": "", "eth2": "bridge0", "eth3": "bond0"} {
		if got := Owner(c, name); got != want {
			t.Errorf("%s is a member of %q, want %q", name, got, want)
		}
	}
}
