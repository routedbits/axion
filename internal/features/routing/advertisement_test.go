package routing

import (
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/testutil"
)

const lan = `interfaces { eth1 { family inet6 { address 2001:db8:1::1/64; address 2001:db8:2::1/112; } unit 30 { vlan-id 30; family inet6 { address 2001:db8:3::1/64; } } } eth2 { family inet6 { autoconf; } } wg0 { wireguard { private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=; } } }
routing-instances { red { interface eth1.30; } }
`

func TestAdvertisements(t *testing.T) {
	got := Render(parse(t, lan+`protocols { router-advertisement {
  interface eth1;
  interface eth1.30 {
    prefix 2001:db8:3::/64 { no-on-link; valid-lifetime 7200; preferred-lifetime 3600; }
    name-server [ 2001:db8::53 fe80::53 ]; search-domain [ example.net lab.example.net ];
    managed; other-config; mtu 1400; default-lifetime 0; preference high; interval 30;
  }
} }`))
	for _, want := range []string{
		`protocol radv ra_eth1 { vrf default; interface "eth1" { max ra interval 600; min ra interval 200; default lifetime 1800; }; }`,
		`protocol radv ra_eth1_30 { vrf "vrf-red"; interface "eth1.30" { max ra interval 30; min ra interval 10; default lifetime 0; default preference high; managed yes; other config yes; link mtu 1400; ` +
			`prefix 2001:db8:3::/64 { autonomous yes; onlink no; valid lifetime 7200; preferred lifetime 3600; }; prefix ::/0 { skip; }; rdnss 2001:db8::53; rdnss fe80::53; dnssl "example.net"; dnssl "lab.example.net"; }; }`,
	} {
		if !strings.Contains(got, want+"\n") {
			t.Errorf("missing %s in\n%s", want, got)
		}
	}
	checkWithBird(t, got)
	checkWithBird(t, Render(parse(t, lan+"protocols { router-advertisement { interface eth1 { interval 4; } } }")))
	if strings.Contains(Render(parse(t, lan)), "radv") {
		t.Error("sent although not configured")
	}
}

func TestValidateAdvertisements(t *testing.T) {
	for text, want := range map[string][]string{
		"interface eth1;": nil,
		"interface eth1 { prefix 2001:db8:2::/112 { no-autonomous; } default-lifetime 600; }": nil,
		"interface eth9;": {"is not configured"},
		"interface wg0;":  {"only ethN"},
		"interface eth2;": {"gets its own address"},
		"interface eth1 { prefix 192.0.2.0/24; prefix 2001:db8:9::/64; prefix 2001:db8:2::/112; prefix 2001:db8:1::/64 { valid-lifetime 60; } }": {"has to be IPv6", "no address in it", "only choose addresses in a /64", "must not be longer"},
		"interface eth1 { name-server [ 192.0.2.1 ff02::1 2001:db8::1 ]; }":                                                                      {"name-server 192.0.2.1", "name-server ff02::1"},
		"interface eth1 { default-lifetime 100; }":                                                                                               {"at least the interval, which is 600"},
	} {
		t.Run(text, func(t *testing.T) {
			testutil.WantErrors(t, Feature{}.Validate(parse(t, lan+"protocols { router-advertisement { "+text+" } }")), want...)
		})
	}
}
