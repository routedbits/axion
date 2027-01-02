package nat64

import (
	"context"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/nat64"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/internal/vrf"
)

func parse(t *testing.T, text string) *config.Node {
	t.Helper()
	instances := schema.NewList("routing-instances", "x", vrf.NameType, schema.NewLeafList("interface", "x", interfaces.NameType))
	return testutil.Config(t, slices.Concat((&Feature{}).Schema(), (interfaces.Feature{}).Schema(), []*schema.Node{instances}), text)
}

const (
	small = `nat { nat64 { from source-address 2001:db8:10::/48; then masquerade; } }`
	full  = `interfaces { eth1; eth2; eth3; }
routing-instances { inside { interface eth2; } outside { interface eth3; } }
nat { nat64 {
  prefix 2001:db8:64::/96;
  from { source-address [ 2001:db8:10::/48 2001:db8:20::/48 ]; interface [ eth1 eth2 ]; }
  then { address 192.0.2.64/30; port 2000-3000; }
  allow-private-destinations; maximum-clients 50; maximum-clients-per-network 7; maximum-sessions 20; mtu 9000;
  routing-instance inside; outside-routing-instance outside;
} }`
)

func TestValidate(t *testing.T) {
	for text, want := range map[string]string{
		small: "", full: "", "": "",
		`nat { nat64 { then masquerade; } }`:                                                             "source-address",
		`nat { nat64 { from source-address 10.0.0.0/8; then masquerade; } }`:                             "IPv6",
		`nat { nat64 { from source-address ::/0; } }`:                                                    "either",
		`nat { nat64 { from source-address ::/0; then { masquerade; address 192.0.2.1; } } }`:            "either",
		`nat { nat64 { from source-address ::/0; then address 127.0.0.1; } }`:                            "address 127.0.0.1",
		`nat { nat64 { from source-address ::/0; then address 244.0.0.0/24; } }`:                         "address 244.0.0.0/24",
		`nat { nat64 { prefix 2001:db8::/64; from source-address ::/0; then masquerade; } }`:             "96 bits",
		`nat { nat64 { prefix 10.0.0.0/8; from source-address ::/0; then masquerade; } }`:                "96 bits",
		`nat { nat64 { prefix 2001:db8:0:0:ff00::/96; from source-address ::/0; then masquerade; } }`:    "bits 64 to 71",
		`nat { nat64 { prefix ff02::/96; from source-address ::/0; then masquerade; } }`:                 "cannot be routed",
		`nat { nat64 { from source-address ::/0; then masquerade; allow-private-destinations; } }`:       "only for public addresses",
		`nat { nat64 { from source-address ::/0; then masquerade; maximum-clients-per-network 5000; } }`: "more than maximum-clients 4096",
	} {
		errs := (&Feature{}).Validate(parse(t, text))
		if want == "" {
			testutil.WantErrors(t, errs)
		} else {
			testutil.WantErrors(t, errs, want)
		}
	}
}

func TestRender(t *testing.T) {
	contains := func(got string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("missing %q in:\n%s", w, got)
			}
		}
	}
	contains(render(parse(t, small)),
		"\t\tip6 saddr { 2001:db8:10::/48 } goto destinations\n",
		"64:ff9b::a00:0/104", "64:ff9b::7f00:0/104", "64:ff9b::c0a8:0/112", "64:ff9b::6440:0/106", "64:ff9b::a9fe:0/112",
		"iifname \"nat64-v4\" meta nfproto ipv6 drop\n", "ct count 1000 } return", "maxseg size set 1432\n",
		"ip saddr 240.0.0.0/5 meta l4proto { tcp, udp } masquerade to :1024-32767\n", "ip saddr 240.0.0.0/5 masquerade\n")
	got := render(parse(t, full))
	contains(got,
		"iifname { eth1 } ip6 saddr { 2001:db8:10::/48, 2001:db8:20::/48 } goto destinations\n",
		"meta sdifname { eth2 } ip6 saddr { 2001:db8:10::/48, 2001:db8:20::/48 } goto destinations\n",
		"2001:db8:64::7f00:0/104", "2001:db8:64::a9fe:0/112", "iifname \"vrf-outside\" ip daddr { 192.0.2.64/30 }", "size 100;", "ct count 20 } return", "maxseg size set 8932\n",
		"snat ip to 192.0.2.64-192.0.2.67:2000-3000 persistent\n", "snat ip to 192.0.2.64-192.0.2.67 persistent\n")
	if strings.Contains(got, "2001:db8:64::a00:0/104") {
		t.Error("private destinations are refused although they are allowed")
	}
}

// TestRulesAreValid loads them into the kernel. That takes a module, which the machine must
// have already; test/topology has real traffic.
func TestRulesAreValid(t *testing.T) {
	testutil.RequireNamespace(t)
	if _, err := os.Stat("/sys/module/nft_connlimit"); err != nil {
		t.Skip("the module to count connections is not loaded")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("no nft")
	}
	x := &translator{}
	f := New(nft.Exec, x.set, x)
	for _, text := range []string{small, full} {
		c := parse(t, text)
		if err := f.Check(context.Background(), c); err != nil {
			t.Errorf("%v\n%s", err, render(c))
		}
		if err := f.Apply(context.Background(), c); err != nil {
			t.Error(err)
		}
	}
	if s, err := f.State(context.Background()); err != nil || !s.Enabled || s.Sessions != 20 {
		t.Errorf("%+v, %v", s, err)
	}
	if err := f.Apply(context.Background(), parse(t, "")); err != nil {
		t.Error(err)
	}
	if out, err := nft.Exec(context.Background(), "", "list", "tables"); err != nil || strings.Contains(string(out), "axion_nat64") {
		t.Errorf("%v: still there: %s", err, out)
	}
}

// translator remembers in which order it was asked for what.
type translator struct {
	calls  []any
	on     bool
	failed error
}

func (x *translator) set(t *netif.Translation) error {
	x.calls = append(x.calls, t)
	return x.failed
}

func (x *translator) Configure(o *nat64.Options) error {
	x.on = o != nil
	x.calls = append(x.calls, o)
	return nil
}
func (x *translator) Status() (nat64.Status, bool)     { return nat64.Status{Clients: 3}, x.on }
func (x *translator) Now() (nat64.Status, bool, error) { return nat64.Status{Clients: 4}, x.on, nil }
func (x *translator) Clients() ([]nat64.Client, error) { return nil, nil }

func TestApply(t *testing.T) {
	x := &translator{}
	var scripts []string
	f := New(func(_ context.Context, in string, _ ...string) ([]byte, error) {
		scripts = append(scripts, in)
		return []byte(`{"nftables": []}`), nil
	}, x.set, x)
	if err := f.Apply(t.Context(), parse(t, full)); err != nil {
		t.Fatal(err)
	}
	o := &nat64.Options{Prefix: prefix(of(parse(t, full))), Clients: 50, Share: 7}
	if want := []any{&netif.Translation{Prefix: o.Prefix, Instance: "inside", Outside: "outside", MTU: 9000}, o}; !reflect.DeepEqual(x.calls, want) {
		t.Errorf("%+v", x.calls)
	}
	if len(scripts) == 0 || !strings.Contains(scripts[0], "axion_nat64") {
		t.Errorf("rules: %q", scripts)
	}
	if s, err := f.State(t.Context()); err != nil || s.Clients != 4 || s.Ports != "2000-3000" || s.Outside != "outside" {
		t.Errorf("%+v, %v", s, err)
	}
	if s, err := f.Recent(t.Context()); err != nil || s.Clients != 3 {
		t.Errorf("%+v, %v", s, err)
	}
	x.calls = nil
	if err := f.Apply(t.Context(), parse(t, "")); err != nil || !reflect.DeepEqual(x.calls, []any{(*netif.Translation)(nil), (*nat64.Options)(nil)}) {
		t.Errorf("%v, %+v", err, x.calls)
	}
	if s, err := f.State(t.Context()); err != nil || s.Enabled {
		t.Errorf("%+v, %v", s, err)
	}
	x.failed = os.ErrPermission
	if err := f.Apply(t.Context(), parse(t, small)); err == nil || !strings.HasPrefix(err.Error(), "nat nat64: ") {
		t.Error(err)
	}
}

func TestTracked(t *testing.T) {
	if got, want := Tracked(parse(t, full)), []string{`iifname "nat64-v4"`, "ip daddr { 192.0.2.64/30 }"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if got := Tracked(parse(t, small)); len(got) != 1 {
		t.Errorf("%q", got)
	}
	if got := Tracked(parse(t, "")); got != nil {
		t.Errorf("%q", got)
	}
}

func TestShare(t *testing.T) {
	for text, want := range map[string]int{
		"2001:db8:10::/48; maximum-clients 100":                                  25,
		"[ 2001:db8:10::/64 2001:db8:11::/64 ]; maximum-clients 100":             25,
		"2001:db8:10::/64; maximum-clients 100":                                  100, // there are no others
		"[ 2001:db8:10::1/128 2001:db8:10::2/128 ]; maximum-clients 100":         100,
		"2001:db8:10::/48; maximum-clients 2":                                    1,
		"2001:db8:10::/48; maximum-clients 100; maximum-clients-per-network 100": 100,
		"2001:db8:10::/64; maximum-clients 100; maximum-clients-per-network 10":  10,
	} {
		c := parse(t, "nat { nat64 { then masquerade; from source-address "+text+"; } }")
		if got := share(of(c)); got != want {
			t.Errorf("%s: %d, want %d", text, got, want)
		}
	}
}
