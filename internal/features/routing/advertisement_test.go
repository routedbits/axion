package routing

import (
	"fmt"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/testutil"
)

const lan = `interfaces { eth1 { family inet6 { address 2001:db8:1::1/64; address 2001:db8:2::1/112; } unit 30 { vlan-id 30; family inet6 { address 2001:db8:3::1/64; } } } eth2 { family inet6 { autoconf; } } eth3 { family inet6 { address fe80::1/64; } } wg0 { wireguard { private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=; } } }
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
		`protocol radv ra_eth1 { vrf default; ipv6 { table ra_none; export none; }; interface "eth1" { max ra interval 600; min ra interval 200; default lifetime 1800; }; }`,
		`protocol radv ra_eth1_30 { vrf "vrf-red"; ipv6 { table ra_none; export none; }; interface "eth1.30" { max ra interval 30; min ra interval 10; default lifetime 0; default preference high; managed yes; other config yes; link mtu 1400; ` +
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

// TestNestedPrefixes: each prefix has its own settings, also if it is a part of another.
func TestNestedPrefixes(t *testing.T) {
	got := Render(parse(t, `interfaces { eth1 { family inet6 { address 2001:db8::1/48; address 2001:db8:0:1::1/64; address 2001:db8:0:1::5/128; address fe80::1/64; } } }
protocols { router-advertisement { interface eth1 { prefix 2001:db8::/48 { no-autonomous; } prefix 2001:db8:0:1::/64; } } }`))
	if want := "prefix 2001:db8:0:1::5/128 { skip; }; prefix 2001:db8:0:1::/64 { autonomous yes; onlink yes; valid lifetime 86400; preferred lifetime 14400; }; prefix 2001:db8::/48 { autonomous no;"; !strings.Contains(got, want) {
		t.Errorf("missing %s in\n%s", want, got)
	}
	checkWithBird(t, got)
}

// TestNAT64Prefix compares with what RFC 8781 says about the option: 13 bits with the lifetime
// in units of 8 seconds, 3 with the length of the prefix, and its first 96 bits.
func TestNAT64Prefix(t *testing.T) {
	for conf, want := range map[string]string{
		"nat64-prefix 64:ff9b::/96;":                     "hex:07:08:00:64:ff:9b:00:00:00:00:00:00:00:00", // 1800 seconds
		"interval 1799; nat64-prefix 2001:db8:a:b::/64;": "hex:15:19:20:01:0d:b8:00:0a:00:0b:00:00:00:00", // 5397 become 5400
		"nat64-prefix 2001:db8:100::/40;":                "hex:07:0c:20:01:0d:b8:01:00:00:00:00:00:00:00",
	} {
		got := Render(parse(t, lan+"protocols { router-advertisement { interface eth1 { "+conf+" } } }"))
		if want = " custom option type 38 value " + want + "; }; }"; !strings.Contains(got, want) {
			t.Errorf("%s: missing %s in\n%s", conf, want, got)
		}
		checkWithBird(t, got)
	}
}

func TestValidateAdvertisements(t *testing.T) {
	var servers []string
	for n := range 52 {
		servers = append(servers, fmt.Sprintf("2001:db8::%x", n+1))
	}
	for text, want := range map[string][]string{
		"interface eth1;": nil,
		"interface eth1 { prefix 2001:db8:2::/112 { no-autonomous; } default-lifetime 600; }": nil,
		"interface eth1 { prefix 2001:db8:1::/64 { valid-lifetime 60; } }":                    nil,
		"interface eth3;": {"not link-local"},
		"interface eth1 { name-server [ " + strings.Join(servers, " ") + " ]; }": {"only 896 fit"},
		"interface eth1 { nat64-prefix 64:ff9b::/100; }":                         {"nat64-prefix 64:ff9b::/100"},
		"interface eth1 { nat64-prefix 2001:db8:0:0:ff00::/96; }":                {"bits 64 to 71"},
		"interface eth1 { nat64-prefix ff02::/96; }":                             {"cannot be routed"},
		"interface eth1 { nat64-prefix 192.0.2.0/24; }":                          {"nat64-prefix 192.0.2.0/24"},
		"interface eth9;": {"is not configured"},
		"interface wg0;":  {"only ethN"},
		"interface eth2;": {"gets its own address"},
		"interface eth1 { prefix 192.0.2.0/24; prefix 2001:db8:9::/64; prefix 2001:db8:2::/112; prefix 2001:db8:1::/64 { valid-lifetime 60; preferred-lifetime 61; } }": {"has to be IPv6", "no address in it", "only choose addresses in a /64", "must not be longer"},
		"interface eth1 { name-server [ 192.0.2.1 ff02::1 2001:db8::1 ]; }":                                                                                             {"name-server 192.0.2.1", "name-server ff02::1"},
		"interface eth1 { default-lifetime 100; }":                                                                                                                      {"at least the interval, which is 600"},
	} {
		t.Run(text, func(t *testing.T) {
			testutil.WantErrors(t, Feature{}.Validate(parse(t, lan+"protocols { router-advertisement { "+text+" } }")), want...)
		})
	}
}
