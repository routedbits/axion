package dyndns

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/dnsprovider"
	"github.com/routedbits/axion/internal/dyndns"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/testutil"
)

func TestFeature(t *testing.T) {
	parse := func(text string) *config.Node {
		t.Helper()
		return testutil.Config(t, slices.Concat(Feature{}.Schema(), (system.Feature{}).Schema(), (interfaces.Feature{}).Schema()), text)
	}
	const providers = ` dns-provider other { cloudflare { api-token abcdefghij0123456789; } } dns-provider home { cloudflare { api-token 0123456789abcdefghij; } } `
	c := parse(`interfaces { eth0 { unit 5 { vlan-id 5; } } } system { host-name r1; ` + providers + `
  dynamic-dns a.example.net { provider home; interface eth0; }
  dynamic-dns b.example.net { provider other; interface eth0.5; family inet6; allow-private; ttl 300; } }`)
	var got []dyndns.Name
	f := Feature{Configure: func(l []dyndns.Name) { got = l }}
	testutil.WantErrors(t, append(config.Validate(c), f.Validate(c)...))
	if err := f.Apply(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	want := []dyndns.Name{
		{Name: "a.example.net", Provider: "home", Access: dnsprovider.Access{Token: "0123456789abcdefghij"}, Interface: "eth0", IPv4: true, IPv6: true, TTL: 60, Owner: "r1"},
		{Name: "b.example.net", Provider: "other", Access: dnsprovider.Access{Token: "abcdefghij0123456789"}, Interface: "eth0.5", IPv6: true, Private: true, TTL: 300, Owner: "r1"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	c = parse(`system { ` + providers + ` dynamic-dns a.example.net { provider gone; interface eth7; } }`)
	testutil.WantErrors(t, append(config.Validate(c), f.Validate(c)...), "gone", "there is no interface eth7", "needs a host-name")
	if _, err := checkName(strings.Repeat("abcdefghi.", 25) + "net"); err != nil {
		t.Error(err)
	}
	if _, err := checkName(strings.Repeat("abcdefghi.", 26) + "net"); err == nil {
		t.Error("accepted a name that is too long")
	}
}
