package nat

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/testutil"
)

func parse(t *testing.T, text string) *config.Node {
	t.Helper()
	return testutil.Config(t, slices.Concat((&Feature{}).Schema(), (interfaces.Feature{}).Schema(), (system.Feature{}).Schema()), text)
}

const full = `nat {
  source {
    rule VPN { from { out-interface eth0; source-address 10.0.0.0/8; destination-address 10.0.0.0/8; } then no-translation; }
    rule LAN { from { out-interface [ eth0 eth0.5 ]; source-address [ 10.0.0.0/8 fd00::/8 ]; } then masquerade; }
    rule MAIL { from { out-interface eth1; source-address 10.0.0.25/32; protocol tcp; destination-port 25; } then address 203.0.113.25; }
    rule NPT { from { out-interface eth1; source-address fd00:1::/48; } then prefix 2001:db8:1::/48; }
  }
  destination {
    rule WEB { from { interface eth0; protocol [ tcp udp ]; destination-port [ 80 443 ]; } then address 10.0.0.80; }
    rule SSH { from { destination-address 203.0.113.9/32; source-address 198.51.100.0/24; protocol tcp; destination-port 2222; } then { address 10.0.0.9; port 22; } }
    rule WEB6 { from { interface eth0; protocol tcp; destination-port 8080; } then { address fd00::80; port 80; } }
    rule NPT { from destination-address 2001:db8:1::/48; then prefix fd00:1::/48; }
    rule ONE { from destination-address 203.0.113.10/32; then address 10.0.0.10; }
  }
}`

func TestRender(t *testing.T) {
	c := parse(t, full)
	testutil.WantErrors(t, (&Feature{}).Validate(c))
	got := Render(c)
	for _, want := range []string{
		"\tcounter source/LAN { }\n",
		"\t\tmeta mark and 0x40000000 != 0 accept\n\t\toifname { eth0 } meta nfproto ipv4 ip saddr { 10.0.0.0/8 } ip daddr { 10.0.0.0/8 } counter name source/VPN accept\n",
		"oifname { eth0, eth0.5 } meta nfproto ipv4 ip saddr { 10.0.0.0/8 } counter name source/LAN masquerade\n",
		"oifname { eth0, eth0.5 } meta nfproto ipv6 ip6 saddr { fd00::/8 } counter name source/LAN masquerade\n",
		"meta l4proto { tcp } th dport { 25 } counter name source/MAIL snat ip to 203.0.113.25\n",
		"counter name source/NPT snat ip6 prefix to ip6 saddr map { fd00:1::/48 : 2001:db8:1::/48 }\n",
		"iifname { eth0 } meta nfproto ipv4 fib daddr . iif type local meta l4proto { tcp, udp } th dport { 80, 443 } counter name destination/WEB dnat ip to 10.0.0.80\n",
		"ip saddr { 198.51.100.0/24 } ip daddr { 203.0.113.9/32 } meta l4proto { tcp } th dport { 2222 } counter name destination/SSH dnat ip to 10.0.0.9:22\n",
		"dnat ip6 to [fd00::80]:80\n",
		"dnat ip6 prefix to ip6 daddr map { 2001:db8:1::/48 : fd00:1::/48 }\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "meta nfproto ipv6 fib daddr . iif type local meta l4proto { tcp, udp }") {
		t.Error("a rule with an IPv4 target matches IPv6")
	}
	if got := Render(parse(t, "")); got != "" {
		t.Errorf("without rules: %q", got)
	}
}

// TestTracked makes sure that both directions of each translation are seen.
func TestTracked(t *testing.T) {
	want := []string{
		"ip saddr { 10.0.0.0/8 }", // VPN is off, but LAN is not
		"ip daddr { 203.0.113.9/32, 203.0.113.10/32, 203.0.113.25/32 }",
		"ip6 saddr { fd00::/8 }",
		"ip6 daddr { 2001:db8:1::/48 }",
	}
	if got := Tracked(parse(t, full)); !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if got := Tracked(parse(t, "nat { source { rule a { from { out-interface eth0; source-address 0.0.0.0/0; } then masquerade; } } }")); !slices.Equal(got, []string{"meta nfproto ipv4"}) {
		t.Errorf("everything: %q", got)
	}
	if got := Tracked(parse(t, "")); got != nil {
		t.Errorf("nothing: %q", got)
	}
}

func TestValidate(t *testing.T) {
	const services = `system { services { ssh { enable; } api { enable; } } }
interfaces { wg0 { wireguard { private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=; listen-port 51820; } } dum0 { family inet { address 10.9.9.9/32; } }
  vxlan1 { vxlan { vni 1; remote-address 198.51.100.1; local-interface dum0; } }
  l2tp1 { l2tp { encapsulation udp; remote-address 198.51.100.1; local-interface dum0; tunnel-id 1; remote-tunnel-id 1; session-id 1; remote-session-id 1; } } } `
	source := func(from, then string) string {
		return "nat { source { rule r { from { " + from + " } then { " + then + " } } } }"
	}
	destination := func(from, then string) string {
		return services + "nat { destination { rule r { from { " + from + " } then { " + then + " } } } }"
	}
	const lan = "out-interface eth0; source-address 10.0.0.0/8;"
	for name, tt := range map[string]struct {
		text string
		want []string
	}{
		"no action":            {source(lan, ""), []string{"nat source rule r: needs exactly one of masquerade"}},
		"two actions":          {source(lan, "masquerade; no-translation;"), []string{"needs exactly one of masquerade"}},
		"everybody":            {source("", "masquerade;"), []string{"from needs out-interface", "from needs source-address"}},
		"families":             {source(lan, "address 2001:db8::1;"), []string{"mixes IPv4 and IPv6"}},
		"prefix length":        {source(lan, "prefix 192.0.2.0/24;"), []string{"needs exactly one source-address of the same length"}},
		"ports":                {source(lan+"destination-port 25;", "masquerade;"), []string{"matching ports needs protocol"}},
		"destination of all":   {destination("interface eth0;", "address 10.0.0.1;"), []string{"from needs destination-address, or interface and destination-port"}},
		"port alone":           {destination("destination-address 192.0.2.1/32;", "address 10.0.0.1; port 80;"), []string{"port needs an address, and a destination-port"}},
		"steals ssh":           {destination("interface eth0; protocol tcp; destination-port 1-1000;", "address 10.0.0.1;"), []string{"port 179 is used by the router itself", "port 22 is used by the router itself"}},
		"steals the API":       {destination("interface eth0; protocol tcp; destination-port 8443;", "address 10.0.0.1;"), []string{"port 8443 is used"}},
		"steals tunnels":       {destination("interface eth0; protocol udp; destination-port 1000-5000;", "address 10.0.0.1;"), []string{"port 1701 is used", "port 4789 is used"}},
		"steals WireGuard":     {destination("interface eth0; protocol [ tcp udp ]; destination-port 51820;", "address 10.0.0.1;"), []string{"port 51820 is used"}},
		"port of other family": {destination("interface eth0; protocol udp; destination-port 22;", "address 10.0.0.1;"), nil},
		"other address":        {destination("destination-address 192.0.2.7/32; protocol tcp; destination-port 22;", "address 10.0.0.1;"), nil},
	} {
		t.Run(name, func(t *testing.T) { testutil.WantErrors(t, (&Feature{}).Validate(parse(t, tt.text)), tt.want...) })
	}
}

func TestRules(t *testing.T) {
	answer, fail := `{"nftables": [{"counter": {"table": "axion", "name": "c_F/T", "packets": 9}}, {"counter": {"table": "axion_nat", "name": "source/LAN", "packets": 3}}]}`, error(nil)
	f := New(func(context.Context, string, ...string) ([]byte, error) { return []byte(answer), fail })
	if l, err := f.Rules(context.Background()); err != nil || !slices.Equal(l, []Rule{{Source, "LAN", 3}}) {
		t.Errorf("got %+v, %v", l, err)
	}
	fail = errors.New("no")
	if _, err := f.Rules(context.Background()); err == nil {
		t.Error("failure ignored")
	}
}

// TestRealNFT loads the ruleset into the kernel, see "make test".
func TestRealNFT(t *testing.T) {
	testutil.RequireNamespace(t)
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft is not installed")
	}
	ctx, f := context.Background(), New(nft.Exec)
	for _, text := range []string{"", full, ""} {
		c := parse(t, text)
		if err := f.Check(ctx, c); err != nil {
			t.Fatalf("%v\n%s", err, Render(c))
		}
		if err := f.Apply(ctx, c); err != nil {
			t.Fatal(err)
		}
		if l, err := f.Rules(ctx); err != nil || text == full && len(l) != 9 {
			t.Errorf("rules %+v, %v", l, err)
		}
	}
}
