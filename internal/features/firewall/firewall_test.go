package firewall

import (
	"context"
	"errors"
	"fmt"
	"github.com/routedbits/axion/internal/nft"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/dhcprelay"
	"github.com/routedbits/axion/internal/features/dns"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/nat64"
	"github.com/routedbits/axion/internal/features/routing"
	"github.com/routedbits/axion/internal/features/speedtest"
	"github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/testutil"
)

func parse(t *testing.T, text string) *config.Node {
	t.Helper()
	return testutil.Config(t, slices.Concat((&Feature{}).Schema(),
		(routing.Feature{}).Schema(), (interfaces.Feature{}).Schema(), (system.Feature{}).Schema(), (dns.Feature{}).Schema(), (dhcprelay.Feature{}).Schema(), (speedtest.Feature{}).Schema(), (&nat64.Feature{}).Schema()), text)
}

// one renders a filter with a single term and returns its rules.
func one(t *testing.T, term string) []string {
	t.Helper()
	c := parse(t, `policy-options {
  prefix-list MIXED { prefix [ 10.0.0.0/8 10.1.0.0/16 2001:db8::/32 ]; }
  prefix-list NONE;
} firewall { filter F { term T { `+term+` } } }`)
	return rules(c, "F", c.Get("firewall").Entry("filter", "F").Entry("term", "T"))
}

func TestRules(t *testing.T) {
	tests := map[string]struct {
		term string
		want []string
	}{
		"match all": {"then accept;", []string{"counter name c_F/T accept"}},
		"stateful":  {"from { state [ established related ]; } then accept;", []string{"ct state { established, related } counter name c_F/T accept"}},
		"interfaces": {"from { interface eth0; out-interface [ wg0 wg1 ]; } then discard;",
			[]string{"iifname { eth0 } oifname { wg0, wg1 } counter name c_F/T drop"}},
		"ports are merged": {"from { protocol tcp; destination-port [ 100-200 22 150-300 ]; } then accept;",
			[]string{"meta l4proto { tcp } th dport { 22, 100-300 } counter name c_F/T accept"}},
		"source port": {"from { protocol udp; source-port 53; } then accept;",
			[]string{"meta l4proto { udp } th sport { 53 } counter name c_F/T accept"}},
		"family only": {"from { family inet6; } then reject;", []string{"meta nfproto ipv6 counter name c_F/T reject"}},
		"one address": {"from { source-address 192.0.2.0/24; } then accept;",
			[]string{"meta nfproto ipv4 ip saddr { 192.0.2.0/24 } counter name c_F/T accept"}},
		"both families, covered prefix dropped": {"from { destination-prefix-list MIXED; } then accept;",
			[]string{"meta nfproto ipv4 ip daddr { 10.0.0.0/8 } counter name c_F/T accept", "meta nfproto ipv6 ip6 daddr { 2001:db8::/32 } counter name c_F/T accept"}},
		"family restricts list": {"from { family inet6; source-prefix-list MIXED; } then accept;",
			[]string{"meta nfproto ipv6 ip6 saddr { 2001:db8::/32 } counter name c_F/T accept"}},
		"any":               {"from { source-address 0.0.0.0/0; } then accept;", []string{"meta nfproto ipv4 counter name c_F/T accept"}},
		"empty list":        {"from { source-prefix-list NONE; } then accept;", nil},
		"families disagree": {"from { source-address 10.0.0.0/8; destination-address 2001:db8::/32; } then accept;", nil},
		"marked by somebody": {"from { dscp [ ef cs1 ]; } then accept;",
			[]string{"meta nfproto ipv4 ip dscp { 46, 8 } counter name c_F/T accept", "meta nfproto ipv6 ip6 dscp { 46, 8 } counter name c_F/T accept"}},
		"mark one family": {"from family inet6; then dscp ef;", []string{"meta nfproto ipv6 counter name c_F/T ip6 dscp set 46"}},
		"mark by address": {"from { source-address 10.0.0.0/8; dscp le; } then { dscp cs0; accept; }",
			[]string{"meta nfproto ipv4 ip saddr { 10.0.0.0/8 } ip dscp { 1 } counter name c_F/T ip dscp set 0 accept"}},
		"maximum rate": {"from { source-prefix-list MIXED; interface eth0; } then { maximum-rate 50m; dscp cs1; accept; }",
			[]string{"meta nfproto ipv4 ip saddr { 10.0.0.0/8 } iifname { eth0 } limit name l_F/T counter name x_F/T drop", "meta nfproto ipv6 ip6 saddr { 2001:db8::/32 } iifname { eth0 } limit name l_F/T counter name x_F/T drop",
				"meta nfproto ipv4 ip saddr { 10.0.0.0/8 } iifname { eth0 } counter name c_F/T ip dscp set 8 accept", "meta nfproto ipv6 ip6 saddr { 2001:db8::/32 } iifname { eth0 } counter name c_F/T ip6 dscp set 8 accept"}},
		"maximum rate and next term": {"then maximum-rate 1m;", []string{"limit name l_F/T counter name x_F/T drop", "counter name c_F/T"}},
		"only counted":               {"from { limit 10; } then next-term;", []string{"limit name l_F/T counter name c_F/T"}},
		"non-terminal actions": {"from { limit 10; } then { log; }",
			[]string{`limit name l_F/T counter name c_F/T log prefix "axion F/T: "`}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if got := one(t, tt.term); !slices.Equal(got, tt.want) {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

const full = `
policy-options { prefix-list MGMT { prefix [ 192.0.2.0/24 2001:db8::/32 ]; } }
firewall {
  input PROTECT; forward TRANSIT; output PROTECT;
  filter PROTECT {
    term established { from { state [ established related ]; } then accept; }
    term mgmt { from { source-prefix-list MGMT; protocol tcp; destination-port [ 8443 8000-9000 ]; } then { log; accept; } }
    term ping { from { protocol [ icmp icmpv6 ]; limit 10; } then accept; }
  }
  filter TRANSIT { default-action accept; term bad-1.x { from { state invalid; interface eth0; out-interface wg0; } then { discard; } } }
  filter UNUSED { default-action reject; }
  filter SLOW { term all { then { maximum-rate 64k; accept; } } }
}`

func TestRenderStructure(t *testing.T) {
	got := Render(parse(t, full))
	for _, want := range []string{
		"type filter hook input priority filter; policy accept;\n\t\tiif lo accept\n\t\ticmpv6 type",
		"type filter hook forward priority filter; policy accept;\n\t\tjump f_TRANSIT\n",
		"limit l_PROTECT/ping { rate 10/second burst 10 packets; }", "limit l_SLOW/all { rate over 8000 bytes/second burst 131072 bytes; }", "limit name l_PROTECT/ping counter name c_PROTECT/ping accept\n\t\tcounter name c_PROTECT/ drop\n\t}", // default action
		"chain f_UNUSED {\n\t\tcounter name c_UNUSED/ reject\n\t}",
		"counter c_TRANSIT/bad-1.x { }",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	got = Render(parse(t, `firewall { control-plane disable; forward F; filter F { term a { from { protocol udp; destination-port 7; } then maximum-rate 1m; } } }`))
	if !strings.Contains(got, "iif lo accept\n\t\tnotrack") || !strings.Contains(got, "oif lo accept\n\t\tnotrack") {
		t.Errorf("Docker cannot translate addresses in\n%s", got)
	}
	if got := Render(parse(t, "firewall { control-plane { disable; } }")); got != "" {
		t.Errorf("nothing configured: %q", got)
	}
}

func TestValidate(t *testing.T) {
	testutil.WantErrors(t, (&Feature{}).Validate(parse(t, full)))
	testutil.WantErrors(t, (&Feature{}).Validate(parse(t, `firewall { input A; output B;
  filter A { term a; term b { then { accept; reject; } } term h { then dscp ef; } term c { from { destination-port 22; } then accept; }
    term d { from { protocol [ tcp icmp ]; source-port 22; } then accept; }
    term e { from { out-interface eth0; } then accept; } }
  filter B { term f { from { interface eth0; } then accept; } term g { then { dscp ef; discard; } }
    term i { then { maximum-rate 1m; reject; } } term k { then maximum-rate 101g; } term j { from limit 5; then { maximum-rate 1m; accept; } } } }`)),
		"term a: has no action", "term b: accept, discard, reject and next-term exclude", "term h: dscp has no effect in an input filter", "term c: matching ports needs",
		"term d: matching ports needs", "term e: out-interface is never known", "term f: interface is never known", "term g: dscp has no effect on packets that are dropped",
		"term i: maximum-rate has no effect", "term k: maximum-rate can be up to 100g", "term j: limit and maximum-rate exclude")
}

func TestApplyLoadsOnlyChanges(t *testing.T) {
	var calls [][]string
	var fail error
	f := New(func(_ context.Context, stdin string, args ...string) ([]byte, error) {
		if strings.HasPrefix(stdin, "table bridge") || strings.HasPrefix(stdin, "table arp") {
			return nil, nil // the first removes what was left behind, see TestARP for the second
		}
		calls = append(calls, args)
		return nil, fail
	})
	ctx, c := context.Background(), parse(t, full)
	step := func(what string, wantCalls int, wantErr bool) {
		t.Helper()
		calls = nil
		if err := f.Apply(ctx, c); (err != nil) != wantErr || len(calls) != wantCalls {
			t.Errorf("%s: err=%v calls=%v", what, err, calls)
		}
	}
	step("first", 1, false)
	step("unchanged", 0, false)
	c = parse(t, "")
	fail = errors.New("no")
	step("failure", 1, true)
	fail = nil
	c = parse(t, full)
	step("state is unknown after a failure", 1, false)

	calls = nil
	if err := f.Check(ctx, c); err != nil || !slices.Contains(calls[0], "-c") {
		t.Errorf("Check must be a dry run: %v %v", err, calls)
	}
}

func TestFiltersErrors(t *testing.T) {
	for name, run := range map[string]nft.Run{
		"failure": func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("x") },
		"garbage": func(context.Context, string, ...string) ([]byte, error) { return []byte("{"), nil },
	} {
		if _, err := New(run).Filters(context.Background()); err == nil {
			t.Error(name)
		}
	}
}

// unload removes all rules. Without a configuration there are still some, and they
// would stop the NAT of tests that run in the same network.
func unload(t *testing.T) {
	t.Helper()
	if _, err := nft.Exec(context.Background(), "", "delete", "table", "inet", "axion"); err != nil {
		t.Error(err)
	}
	_, _ = nft.Exec(context.Background(), "", "delete", "table", "arp", "axion")
}

// TestARP: the limit for ARP goes with the protection, and a kernel without it is no reason
// to refuse a configuration.
func TestARP(t *testing.T) {
	loaded, missing := "", false
	f := New(func(_ context.Context, stdin string, args ...string) ([]byte, error) {
		if strings.HasPrefix(stdin, "table arp") {
			if missing {
				return nil, errors.New("nft: Operation not supported")
			}
			loaded = stdin
		}
		return []byte(`{"nftables":[{"counter":{"family":"arp","table":"axion","name":"c_control-plane/arp","packets":7,"bytes":1}}]}`), nil
	})
	dropped := func(text string) (n int) {
		t.Helper()
		c := parse(t, text)
		if err := errors.Join(f.Check(t.Context(), c), f.Apply(t.Context(), c)); err != nil {
			t.Fatal(err)
		}
		l, err := f.Filters(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		n = -1
		for _, x := range l {
			for _, term := range x.Terms {
				if x.Name == ControlPlane && term.Name == "arp" {
					n = int(term.Packets)
				}
			}
		}
		return n
	}
	if n := dropped(""); n != 7 || !strings.Contains(loaded, "limit rate over 10000/second") || !strings.Contains(loaded, "limit rate over 100/second") {
		t.Errorf("by default: %d, %s", n, loaded)
	}
	if dropped("firewall { control-plane { arp-query-rate 7; } }"); !strings.Contains(loaded, "oif limit rate over 7/second") {
		t.Errorf("another rate: %s", loaded)
	}
	if n := dropped("firewall { control-plane { disable; } }"); n != -1 || strings.Contains(loaded, "limit") {
		t.Errorf("turned off: %d, %s", n, loaded)
	}
	if rules, err := f.Rules(t.Context()); err != nil || strings.Count(rules, "nftables") != 1 {
		t.Errorf("rules: %s, %v", rules, err)
	}
	missing = true
	if err := f.Check(t.Context(), parse(t, "")); err == nil {
		t.Error("nobody hears that the protection is missing")
	}
	f.Container = true // nobody there can change the kernel
	if n := dropped(""); n != -1 {
		t.Errorf("without support: %d", n)
	}
}

// TestRealNFT loads the ruleset into the kernel. It needs its own network
// namespace, see "make test".
func TestRealNFT(t *testing.T) {
	testutil.RequireNamespace(t)
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft is not installed")
	}
	defer unload(t)
	ctx := context.Background()
	f := New(nft.Exec)
	for _, text := range []string{"", full, protected, checked, tunnels, carriers, sessions, segments, ""} {
		c := parse(t, text)
		if err := f.Check(ctx, c); err != nil {
			t.Fatalf("%v\n%s", err, Render(c))
		}
		if err := f.Apply(ctx, c); err != nil {
			t.Fatal(err)
		}
		got, err := f.Filters(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if text == "" && (len(got) == 0 || got[0].Terms[len(got[0].Terms)-1].Name != queryTerm) {
			t.Errorf("the limit for ARP was not loaded: %+v", got)
		}
		if text != full {
			continue
		}
		names := ""
		for _, x := range got[1:] {
			names += fmt.Sprint(x.Name, x.Places, len(x.Terms), " ")
		}
		if want := "PROTECT[input output] 4 TRANSIT[forward] 2 UNUSED[] 1 SLOW[] 2 "; got[0].Name != ControlPlane || names != want {
			t.Errorf("filters: %s, want %s", names, want)
		}
		bad, def := got[2].Terms[0], got[2].Terms[1]
		if bad != (Term{Name: "bad-1.x", Action: "discard"}) || def != (Term{Name: DefaultTerm, Action: "accept"}) {
			t.Errorf("terms: %+v, %+v", bad, def)
		}
	}
	// Hosts stay known when the daemon starts again or the rate changes, also after a version
	// with other sets.
	list := func() string {
		out, err := nft.Exec(ctx, "", "list", "table", "arp", "axion")
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	if _, err := nft.Exec(ctx, "add element arp axion hosts { \"lo\" . 192.0.2.77 }", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	c := parse(t, "firewall { control-plane { arp-query-rate 7; } }")
	again := New(nft.Exec)
	if err := errors.Join(again.Check(ctx, c), again.Apply(ctx, c)); err != nil {
		t.Fatal(err)
	}
	if l := list(); !strings.Contains(l, "192.0.2.77") || strings.Count(l, "over 7/second") != 1 || strings.Contains(l, "over 100/second") {
		t.Errorf("after a change: %s", l)
	}
	if _, err := nft.Exec(ctx, "delete table arp axion\ntable arp axion { set hosts { type ipv4_addr; }; }", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	again = New(nft.Exec)
	if err := errors.Join(again.Check(ctx, c), again.Apply(ctx, c)); err != nil || !strings.Contains(list(), "over 7/second") {
		t.Errorf("after another version: %v", err)
	}
	if _, err := nft.Exec(ctx, "bogus", "-f", "-"); err == nil || !strings.Contains(err.Error(), "syntax error") {
		t.Errorf("err = %v", err)
	}
}

const protected = `
interfaces { eth1; wg0 { wireguard { private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; listen-port 51820; } } }
system { services { api { enable; port 9443; } } }
routing-options { router-id 1.1.1.1; autonomous-system 65000; }
protocols { bgp { group g { type external; peer-as 65001;
  neighbor 192.0.2.1; neighbor 198.51.100.7; neighbor 2001:db8::1; listen-range 192.0.2.0/24; } } }
routing-instances { red { interface eth1; protocols { bgp { group g { type internal; neighbor 10.0.0.1; } } } } }
firewall { clamp-mss [ wg0 eth1 ]; control-plane { icmp-rate 7; }
  input IN; filter IN { term a { from { state established; } then accept; } term b { from { interface [ wg0 eth1 ]; } then accept; } } }`

// TestSpeedServer: only those who may use the server reach it, whatever else is off.
func TestSpeedServer(t *testing.T) {
	const conf = "system { services { speed-test { allow [ 10.0.0.0/8 10.1.0.0/16 2001:db8::/32 ]; %s } } } routing-instances { red; } firewall { control-plane { %s } }"
	got := Render(parse(t, fmt.Sprintf(conf, "", "disable;")))
	want := "\tchain speed_test {\n\t\ttype filter hook input priority filter - 11; policy accept;\n\t\tiif lo accept\n\t\tfrag nexthdr { 0, 43, 44, 51, 60, 135 } drop\n" +
		"\t\tiifname != \"vrf-*\" ip saddr { 10.0.0.0/8 } meta l4proto { tcp, udp } th dport 5201 accept\n" +
		"\t\tiifname != \"vrf-*\" ip6 saddr { 2001:db8::/32 } meta l4proto { tcp, udp } th dport 5201 accept\n" +
		"\t\tmeta l4proto { tcp, udp } th dport 5201 counter name c_speed-test/not-allowed drop\n"
	if !strings.Contains(got, want) {
		t.Errorf("missing\n%s\nin\n%s", want, got)
	}
	got = Render(parse(t, fmt.Sprintf(conf, "routing-instance red; port 6000;", "")))
	if strings.Count(got, "iifname \"vrf-red\" ip saddr { 10.0.0.0/8 } meta l4proto { tcp, udp } th dport 6000 accept") != 2 {
		t.Errorf("not at full speed in its instance:\n%s", got)
	}
}

func TestControlPlane(t *testing.T) {
	got := Render(parse(t, protected))
	for _, want := range []string{
		// A neighbor inside a listening range must not make overlapping elements.
		"iifname != \"vrf-*\" ip saddr { 192.0.2.0/24, 198.51.100.7/32 } tcp dport 179 accept",
		"iifname \"vrf-red\" ip saddr { 10.0.0.1/32 } tcp dport 179 accept",
		"iifname { wg0 } counter name c_IN/b accept", "meta sdifname { eth1 } counter name c_IN/b accept",
		"ip6 saddr { 2001:db8::1/128 } udp dport { 3784, 3785, 4784 } accept",
		"tcp dport 179 counter name c_control-plane/bgp-unknown-neighbor drop",
		"meta l4proto { icmp, icmpv6 } limit rate 7/second burst 7 packets accept",
		"icmp type echo-reply ct state established accept", "icmpv6 type echo-reply ct state established accept",
		"ct state established accept\n\t\ttcp dport 179 counter",
		"udp dport { 51820 } accept", "tcp dport { 9443 } tcp flags",
		"\t\tiifname { wg0 } tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu",
		"\t\tmeta sdifname { eth1 } tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu",
		"\t\toifname { wg0, eth1 } tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu",
		"notrack", "fib daddr . iif type local accept",
		"nd-neighbor-advert } limit rate 1000/second burst 1000 packets accept\n\t\ticmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-redirect } limit rate 1000/second",
		"nd-redirect } ip6 hoplimit != 255 counter name c_control-plane/neighbor-discovery-from-afar drop",
		"add @management6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate",
		"\t\tcounter name c_control-plane/other drop",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if got := Render(parse(t, full)); strings.Contains(got, "notrack") {
		t.Error("the forward filter looks at the state, so connections must be tracked")
	}
	if got := Render(parse(t, "routing-options { autonomous-system 1; } protocols { bgp { group g { type external; listen-range 0.0.0.0/0; } } }")); !strings.Contains(got, "iifname != \"vrf-*\" meta nfproto ipv4 tcp dport 179 accept") {
		t.Errorf("listening everywhere:\n%s", got)
	}
	got = Render(parse(t, "interfaces { eth1; eth2; } routing-instances { red { interface eth2; } } protocols { dhcp-relay { interface eth1 { server [ 192.0.2.1 2001:db8::1 ]; } interface eth2 { server 192.0.2.1; } } }"))
	established := strings.Index(got, "meta l4proto { tcp, udp } ct state established accept")
	for _, match := range []string{"iifname { eth1 } ip saddr { 192.0.2.1/32 } udp dport 67", "iifname { eth1 } udp dport 67", "iifname { eth1 } ip6 saddr { 2001:db8::1/128 } udp dport 547", "iifname { eth1 } udp dport 547", "meta sdifname { eth2 } udp dport 67"} {
		at := strings.Index(got, match+" limit rate 200/second burst 200 packets accept")
		if at < 0 || at > established || !strings.Contains(got, match+" counter name c_control-plane/dhcp-relay drop") {
			t.Errorf("missing %q in:\n%s", match, got)
		}
	}
	testutil.WantErrors(t, (&Feature{}).Validate(parse(t, "firewall { filter control-plane; }")), "reserved")
}

func TestNAT64IsTracked(t *testing.T) {
	got := Render(parse(t, "nat { nat64 { from source-address 2001:db8::/32; then address 192.0.2.64/30; } }"))
	for _, want := range []string{"\t\tiifname \"nat64-v4\" accept\n", "\t\tip daddr { 192.0.2.64/30 } accept\n"} {
		if before, _, ok := strings.Cut(got, want); !ok || strings.Contains(before, "notrack") {
			t.Errorf("missing %q before notrack in:\n%s", want, got)
		}
	}
}

func TestDNSServers(t *testing.T) {
	const server = "dns { server ns1 { service-address [ 192.0.2.53 2001:db8::53 ]; address 198.51.100.1; zone example.net; } }\n"
	got := Render(parse(t, server+"firewall { control-plane { dns-rate 9; } input IN; filter IN { term a { from { state established; } then accept; } } }"))
	for _, want := range []string{
		"meta l4proto { tcp, udp } ip daddr { 192.0.2.53/32, 198.51.100.1/32 } th dport 53 limit rate 9/second burst 9 packets accept",
		"ip6 daddr { 2001:db8::53/128 } th dport 53 counter name c_control-plane/dns drop",
		"hook prerouting priority raw; policy accept;\n\t\tip daddr { 192.0.2.53/32, 198.51.100.1/32 } udp dport 53 fib daddr type local notrack",
		"hook output priority raw; policy accept;\n\t\tip saddr { 192.0.2.53/32, 198.51.100.1/32 } udp sport 53 notrack",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	for _, filter := range []string{"input F; filter F { term a { from { state new; } then accept; } }", "output F; filter F { term a { from { state established; } then accept; } }"} {
		if got := Render(parse(t, server+"firewall { "+filter+" }")); strings.Contains(got, "53 notrack") {
			t.Errorf("the filter would not see its packets:\n%s", got)
		}
	}
}

const tunnels = `
interfaces {
  eth1 { family inet { address 192.0.2.1/24; } } eth2;
  dum0 { family inet { address 10.9.9.1/32; } family inet6 { address fe80::9/64; address 2001:db8:9::1/128; } }
  wg0 { wireguard { private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; listen-port 51820; routing-instance red; local-address 192.0.2.1; } }
  wg1 { wireguard { private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; listen-port 51821; local-interface dum0; } }
  wg3 { disable; wireguard { private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; listen-port 51820; } }
  wg2 { wireguard { private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; } } }
routing-options { router-id 1.1.1.1; autonomous-system 65000; }
routing-instances { red { interface eth1; }
  blue { interface eth2; protocols { bgp { group g { type internal; bfd; neighbor 10.0.0.1; } } } } }
firewall { control-plane { disable; } }`

func TestTunnels(t *testing.T) {
	c := parse(t, tunnels)
	o := interfaces.Outers(c)
	got := Render(c)
	for _, want := range []string{
		fmt.Sprintf("meta mark %#x ip saddr set 192.0.2.1\n", o[0].Mark()),
		fmt.Sprintf("meta mark %#x ip saddr set 10.9.9.1\n", o[1].Mark()),
		fmt.Sprintf("meta mark %#x ip6 saddr set 2001:db8:9::1\n", o[1].Mark()),
		"iifname != \"vrf-red\" udp dport 51820 drop", "iifname \"vrf-*\" udp dport 51821 drop",
		// Forged answers to questions that were asked in the default instance.
		"iifname \"vrf-*\" meta l4proto udp ct mark 0x1 drop",
		"oifname != { \"vrf-*\", \"eth1\", \"eth2\" } meta l4proto udp ct mark set 0x1",
		"notrack", // what passes through stays out of the connection table
		// The kernel would give these to BFD of the default instance.
		"iifname \"vrf-red\" udp dport { 3784, 3785, 4784 } drop",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Count(got, "dport 51820 drop") != 1 {
		t.Errorf("rules for a tunnel that is disabled:\n%s", got)
	}
	if strings.Contains(got, `"vrf-blue" udp dport { 3784`) {
		t.Errorf("an instance with BFD of its own needs no rule:\n%s", got)
	}
	// In a container, the kernel may mix instances without being told to.
	if got := Render(parse(t, protected)); strings.Contains(got, "tunnel_") || strings.Contains(got, "ct mark") || !strings.Contains(got, "iifname \"vrf-*\" udp dport 51820 drop") {
		t.Errorf("no tunnel has an instance:\n%s", got)
	}
}

// TestQuestionsInInstance: the router asks something over UDP in an instance,
// such as the time, while a tunnel uses one. Both ends of a cable are here, each
// in an instance of its own.
// TestRelayOfAnotherInstance: with a tunnel between instances, the kernel gives packets of
// an instance to sockets without one.
func TestRelayOfAnotherInstance(t *testing.T) {
	const instances = `routing-instances { red { interface eth2; } blue { interface eth3; } servers { interface eth4; } } interfaces { eth1; eth2; eth3; eth4; } `
	got := Render(parse(t, instances+`protocols { dhcp-relay { interface eth1 { server 192.0.2.1; routing-instance servers; } interface eth2 { server [ 192.0.2.1 2001:db8::1 ]; } } }`))
	for rule, want := range map[string]bool{
		`iifname "vrf-blue" udp dport 67 drop`: true, `iifname "vrf-blue" udp dport 547 drop`: true,
		`iifname "vrf-red" udp dport 67 drop`: false, `iifname "vrf-red" udp dport 547 drop`: false,
		`iifname "vrf-servers" udp dport 67 drop`: false, `iifname "vrf-servers" udp dport 547 drop`: true,
	} {
		if strings.Contains(got, rule) != want {
			t.Errorf("%q: want %v in\n%s", rule, want, got)
		}
	}
	if got := Render(parse(t, instances)); strings.Contains(got, "udp dport 67 drop") {
		t.Errorf("without a relay:\n%s", got)
	}
}

func TestQuestionsInInstance(t *testing.T) {
	testutil.RequireNamespace(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := netif.Kernel{}
	if err := k.CreateInstance("ask"); errors.Is(err, unix.EOPNOTSUPP) {
		t.Skip("this kernel has no VRF module loaded")
	} else {
		check(err)
	}
	defer func() { check(k.Delete("vrf-ask")) }()
	check(k.CreateInstance("answer"))
	defer func() { check(k.Delete("vrf-answer")) }()
	a := netlink.NewLinkAttrs()
	a.Name = "eth81"
	check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: a, PeerName: "eth82"}))
	defer func() { check(k.Delete("eth81")) }()
	for _, x := range [][3]string{{"eth81", "ask", "10.81.0.1/24"}, {"eth82", "answer", "10.81.0.2/24"}} {
		check(k.SetInstance(x[0], x[1]))
		check(k.SetUp(x[0], true))
		check(k.AddAddress(x[0], netip.MustParsePrefix(x[2])))
	}
	f := New(nft.Exec)
	ctx := context.Background()
	check(f.Apply(ctx, parse(t, `interfaces { eth81; eth82; wg0 { wireguard { private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; listen-port 51820; routing-instance ask; } } }
routing-instances { ask { interface eth81; } answer { interface eth82; } }`)))
	defer unload(t)

	within := func(device string) func(string, string, syscall.RawConn) error {
		return func(_, _ string, c syscall.RawConn) error {
			var err error
			return errors.Join(c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), device) }), err)
		}
	}
	l := net.ListenConfig{Control: within("vrf-answer")}
	server, err := l.ListenPacket(ctx, "udp", "10.81.0.2:5300")
	check(err)
	defer func() { _ = server.Close() }()
	go func() {
		b := make([]byte, 10)
		for {
			n, from, err := server.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = server.WriteTo(b[:n], from)
		}
	}()
	// The default instance has the same addresses on another interface. What
	// arrives in "ask" is no answer to its questions, not even if it is there
	// before them.
	check(k.Create("dum81", netif.Dummy))
	defer func() { check(k.Delete("dum81")) }()
	check(k.SetUp("dum81", true))
	check(k.AddAddress("dum81", netip.MustParsePrefix("10.81.0.1/24")))
	if b, _ := os.ReadFile("/proc/sys/net/ipv4/udp_l3mdev_accept"); string(b) != "1\n" {
		t.Error("the container needs net.ipv4.udp_l3mdev_accept=1, see the Makefile")
	}
	for i, early := range []bool{false, true} {
		own := &net.UDPAddr{IP: net.IPv4(10, 81, 0, 1), Port: 5400 + i}
		question, err := net.DialUDP("udp", own, &net.UDPAddr{IP: net.IPv4(10, 81, 0, 2), Port: 5300})
		check(err)
		forge := func() {
			_, err := server.WriteTo([]byte("forged"), own)
			check(err)
			time.Sleep(50 * time.Millisecond)
		}
		if early {
			forge()
			check(question.SetReadDeadline(time.Now().Add(time.Millisecond)))
			_, _ = question.Read(make([]byte, 10)) // nothing was asked yet
		}
		_, err = question.Write([]byte("name?"))
		check(err)
		forge()
		check(question.SetReadDeadline(time.Now().Add(100 * time.Millisecond)))
		if n, err := question.Read(make([]byte, 10)); err == nil {
			t.Errorf("early %v: an answer of %d bytes from another instance", early, n)
		}
		check(question.Close())
	}

	d := net.Dialer{Control: within("vrf-ask")}
	c, err := d.Dial("udp", "10.81.0.2:5300")
	check(err)
	defer func() { _ = c.Close() }()
	_, err = c.Write([]byte("time?"))
	check(err)
	check(c.SetReadDeadline(time.Now().Add(3 * time.Second)))
	if _, err := c.Read(make([]byte, 10)); err != nil {
		t.Errorf("no answer: %v", err)
	}
}

const carriers = `
interfaces { eth1; gre1 { tunnel { remote-address 198.51.100.1; routing-instance red; } } ipip1 { tunnel { remote-address 2001:db8::9; } } }
routing-instances { red { interface eth1; } }
firewall { input IN; filter IN { term t { from { protocol [ gre ipip ipv6 ]; } then accept; } } }`

func TestCarriers(t *testing.T) {
	got := Render(parse(t, carriers))
	const red, other = "\t\tiifname \"vrf-red\" ip saddr 198.51.100.1 meta l4proto gre @th,0,1 0 @th,2,1 0 accept\n", "\t\tiifname != \"vrf-*\" ip6 saddr 2001:db8::9 meta l4proto { 4, 41 } accept\n"
	// Once to keep the instances apart, and once without a limit.
	if strings.Count(got, red+other) != 2 || !strings.Contains(got, other+"\t\tmeta l4proto { gre, 4, 41 } drop") ||
		!strings.Contains(got, "meta l4proto { gre, 4, 41 } counter") || !strings.Contains(got, "meta l4proto { gre, 4, 41 } counter name c_IN/t accept") {
		t.Errorf("got:\n%s", got)
	}
	if got := Render(parse(t, protected)); strings.Contains(got, "gre") {
		t.Errorf("there is no tunnel:\n%s", got)
	}
}

// TestCarrierOfAnotherInstance: two tunnels to the same address, in two
// instances, differ by their keys only. A packet with the key of the one arrives
// in the instance of the other, where the kernel finds no tunnel for it.
func TestCarrierOfAnotherInstance(t *testing.T) {
	testutil.RequireNamespace(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := netif.Kernel{}
	if err := k.CreateInstance("carry"); errors.Is(err, unix.EOPNOTSUPP) {
		t.Skip("this kernel has no VRF module loaded")
	} else {
		check(err)
	}
	defer func() { check(k.Delete("vrf-carry")) }()
	check(k.CreateInstance("away"))
	defer func() { check(k.Delete("vrf-away")) }()
	a := netlink.NewLinkAttrs()
	a.Name = "eth81"
	check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: a, PeerName: "eth82"}))
	defer func() { check(k.Delete("eth81")) }()
	here, there := netip.MustParseAddr("10.84.0.1"), netip.MustParseAddr("10.84.0.2")
	address := func(name, instance, prefix string) {
		t.Helper()
		if instance != "" {
			check(k.SetInstance(name, instance))
		}
		check(k.SetUp(name, true))
		check(k.AddAddress(name, netip.MustParsePrefix(prefix)))
	}
	address("eth81", "carry", "10.84.0.1/24")
	address("eth82", "away", "10.84.0.2/24")
	for name, c := range map[string]netif.Carrier{
		"gre1": {Remote: there, Key: 1}, "gre2": {Remote: there, Key: 2, Instance: "carry"},
		"gre11": {Local: there, Remote: here, Key: 1, Instance: "away"}, "gre12": {Local: there, Remote: here, Key: 2, Instance: "away"},
	} {
		check(k.CreateCarrier(name, netif.GRE, c))
		defer func() { check(k.Delete(name)) }()
	}
	address("gre1", "", "10.85.1.1/24")
	address("gre2", "carry", "10.85.2.1/24")
	address("gre11", "away", "10.85.1.2/24")
	address("gre12", "away", "10.85.2.2/24")

	f := New(nft.Exec)
	defer unload(t)
	check(f.Apply(context.Background(), parse(t, `interfaces { eth81; gre1 { tunnel { remote-address 10.84.0.2; key 1; } } gre2 { tunnel { remote-address 10.84.0.2; key 2; routing-instance carry; } } }
routing-instances { carry { interface [ eth81 gre2 ]; } }`)))
	received := func(name string) uint64 {
		l, err := netlink.LinkByName(name)
		check(err)
		return l.Attrs().Statistics.RxPackets
	}
	// IPv6 has sent packets of its own before there was a firewall.
	before := map[string]uint64{"gre1": received("gre1"), "gre2": received("gre2")}
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		return errors.Join(c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), "vrf-away") }), err)
	}}
	var to []net.Conn
	for _, address := range []string{"10.85.1.1:9", "10.85.2.1:9"} {
		c, err := d.Dial("udp", address)
		check(err)
		defer func() { _ = c.Close() }()
		to = append(to, c)
	}
	// Both go over the same cable. If the kernel has to ask for the address at its other end
	// again, they wait for a second. Once those for gre2 are there, so are those for gre1.
	for end := time.Now().Add(30 * time.Second); received("gre2")-before["gre2"] < 3; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("gre2 has received %d packets", received("gre2")-before["gre2"])
		}
		for _, c := range to {
			_, _ = c.Write([]byte("x"))
		}
	}
	if n := received("gre1") - before["gre1"]; n > 0 {
		t.Errorf("gre1 has received %d packets", n)
	}
}

const checked = `interfaces { eth1; eth2 { unit 100 { vlan-id 100; } } }
firewall { control-plane { disable; } source-check { interface eth1 { family { inet strict; inet6 loose; } } interface eth2.100 { family inet6 strict; } } }`

func TestSourceCheck(t *testing.T) {
	c := parse(t, checked)
	testutil.WantErrors(t, (&Feature{}).Validate(c))
	text, filters := render(c)
	for _, want := range []string{
		"hook prerouting priority raw - 10;", "ip6 saddr { ::, fe80::/10 } accept",
		"chain source_eth1 {\n\t\tmeta nfproto ipv4 fib saddr . iif oif missing counter name c_source-check/eth1/inet drop\n",
		`meta nfproto ipv6 fib saddr oif missing counter name c_source-check/eth1/inet6 drop`,
		"chain source_eth2.100 {\n\t\tmeta nfproto ipv6 fib saddr . iif oif missing counter name c_source-check/eth2.100/inet6 drop\n",
		`iifname vmap { "eth1" : jump source_eth1, "eth2.100" : jump source_eth2.100 }`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	if len(filters) != 1 || filters[0].Name != SourceCheck || len(filters[0].Terms) != 3 {
		t.Errorf("filters: %+v", filters)
	}
	testutil.WantErrors(t, (&Feature{}).Validate(parse(t, `interfaces { eth1; }
firewall { filter source-check; source-check { interface eth1; interface eth1.5 { family inet loose; } } }`)),
		"interface eth1: family inet or family inet6", "interface eth1.5: there is no such interface", "filter source-check: this name is reserved")
}
