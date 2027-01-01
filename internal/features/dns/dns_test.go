package dns

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/dns"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/routing"
	"github.com/routedbits/axion/internal/testutil"
)

const key = "GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ="

func parse(t *testing.T, text string) *config.Node {
	t.Helper()
	return testutil.Config(t, slices.Concat(Feature{}.Schema(), interfaces.Feature{}.Schema(), routing.Feature{}.Schema()), text)
}

func TestApply(t *testing.T) {
	var got []dns.Server
	apply := func(text string) []dns.Server {
		t.Helper()
		if err := (Feature{Configure: func(l []dns.Server) { got = l }}).Apply(t.Context(), parse(t, text)); err != nil {
			t.Fatal(err)
		}
		return got
	}
	l := apply(`routing-instances { RED; }
dns { server ns1 { routing-instance RED; service-address 2001:db8::53; memory-limit 100;
  zone Example.NET. { dnssec { nsec3; key a { role ksk; private-key "` + key + `"; } } } } server ns2 { address 192.0.2.1; zone example.org; } }`)
	if len(l) != 2 || l[0].Instance != "RED" || l[0].Memory != 100 || l[1].Memory != defaultMemory || l[1].ResponseRate != defaultRate || len(l[0].Service) != 1 || len(l[1].Addresses) != 1 {
		t.Fatalf("%+v", l)
	}
	want := dns.Zone{Name: "example.net", NSEC3: true, Keys: []dns.Key{{Name: "a", Algorithm: "ecdsap256sha256", Role: dns.KSK, Private: key}}}
	if !reflect.DeepEqual(l[0].Zones, []dns.Zone{want}) {
		t.Errorf("%+v", l[0].Zones)
	}
	if l := apply(""); len(l) != 0 {
		t.Errorf("%+v", l)
	}
}

func TestValidate(t *testing.T) {
	validate := func(text string, want ...string) {
		t.Helper()
		testutil.WantErrors(t, Feature{}.Validate(parse(t, text)), want...)
	}
	validate("")
	validate(`routing-instances { RED; }
dns { server a { address 192.0.2.1; zone example.net { dnssec { key a { private-key "` + key + `"; } } } } server b { routing-instance RED; address 192.0.2.1; zone example.net; } }`)
	validate("dns { server a; }", "needs an address or a service-address", "needs at least one zone")
	validate(`interfaces { eth0 { family inet { address 192.0.2.1/24; } } }
dns { server a { address [ 192.0.2.1 127.0.0.1 ]; zone x; } server b { address 192.0.2.1; service-address [ 192.0.2.2 fe80::1 ]; zone x { dnssec { nsec3; } } } server c { service-address [ 192.0.2.1 192.0.2.2 ]; zone x { dnssec { key a { role zsk; private-key "`+key+`"; } } } } }`,
		"server a: 127.0.0.1 cannot be", "server b: 192.0.2.1 is also an address of dns server a", "server b: fe80::1 cannot be", "server b: zone x: dnssec needs a key",
		"server c: 192.0.2.1 is also an address of dns server b", "server c: 192.0.2.2 is also an address of dns server b", "server c: service-address 192.0.2.1 is also an address of interfaces eth0", "zone x dnssec: the keys for ecdsap256sha256 do not sign everything")
}

func TestCheck(t *testing.T) {
	unbound := errors.New("not here")
	c := parse(t, "routing-instances { RED; } dns { server a { routing-instance RED; } server b; }")
	if err := (Feature{Unbound: unbound}).Check(t.Context(), c); !errors.Is(err, unbound) {
		t.Error(err)
	}
	if err := (Feature{}).Check(t.Context(), c); err != nil {
		t.Error(err)
	}
	small := errors.New("needs more memory")
	if err := (Feature{Fits: func(l []dns.Server) error {
		if len(l) != 2 {
			t.Errorf("%+v", l)
		}
		return small
	}}).Check(t.Context(), c); !errors.Is(err, small) {
		t.Error(err)
	}
}
