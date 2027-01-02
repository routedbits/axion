package routing

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/vrrp"
	"github.com/routedbits/axion/internal/relay"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/internal/vrf"
)

func parse(t *testing.T, text string) *config.Node {
	t.Helper()
	return testutil.Config(t, append(Feature{}.Schema(), interfaces.Feature{}.Schema()...), text)
}

const full = `
routing-options {
  router-id 192.0.2.1; autonomous-system 65000;
  static {
    0.0.0.0/0 { next-hop [ 192.0.2.254 192.0.2.253 ]; }
    10.0.0.0/8 { discard; }
    10.1.0.0/16 { reject; }
    10.2.0.0/16 { interface wg0; }
    ::/0 { next-hop fe80::1; interface eth0; }
  }
}
policy-options {
  prefix-list OURS { prefix [ 10.0.0.0/8 2001:db8::/32 ]; }
  prefix-list NONE;
  community BLUE { members [ 65000:1 65000:1:2 ]; }
  policy-statement TRANSIT-IN.1 {
    term own { from { prefix-list OURS; } then reject; }
    term none { from { prefix-list NONE; } then reject; }
    term long { from { route-filter 0.0.0.0/0 { upto 24; } route-filter ::/0 { upto 48; } route-filter 172.16.0.0/12 { match longer; } }
      then { local-preference 200; metric 5; community { set BLUE; } accept; } }
  }
  policy-statement TRANSIT_OUT {
    term own { from { protocol [ static direct ]; family inet; route-filter 10.0.0.0/8 { match orlonger; } }
      then { as-path-prepend 2; community { add BLUE; } accept; } }
    term blue { from { community BLUE; origin-as [ 65001 65002 ]; } then { community { delete BLUE; } } }
    term rest { then reject; }
  }
}
protocols { bgp {
  group transit {
    type external; peer-as 64500; multihop 2; hold-time 30; authentication-key s3cret; import TRANSIT-IN.1; export [ TRANSIT_OUT ];
    neighbor 198.51.100.1 { description "ACME \"east\""; family inet { prefix-limit 1000000; } family inet6; }
    neighbor 2001:db8:1::1 { peer-as 64501; disable; local-address 2001:db8:1::2; }
  }
  group core { type internal; next-hop-self; route-reflector-client; local-address 192.0.2.1; neighbor 192.0.2.2 { passive; } }
  group ll { type external; peer-as 64502; neighbor fe80::2 { interface eth0; } }
} }`

func TestRenderStaticRoutes(t *testing.T) {
	got := Render(parse(t, full))
	for _, want := range []string{
		"route 0.0.0.0/0 via 192.0.2.253 via 192.0.2.254;",
		"route 10.0.0.0/8 blackhole;", "route 10.1.0.0/16 unreachable;",
		`route 10.2.0.0/16 via "wg0";`, `route ::/0 via fe80::1%'eth0';`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}

func TestRenderNeighbors(t *testing.T) {
	_, got, _ := strings.Cut(Render(parse(t, full)), "protocol bgp ")
	want := `bgp_198_51_100_1 {
	vrf default;
	description "ACME 'east'";
	local as 65000;
	neighbor 198.51.100.1 as 64500;
	multihop 2;
	hold time 30;
	authentication md5;
	password "s3cret";
	ipv4 {
		table master4;
		import filter { policy_TRANSIT_mIN_d1_1(); reject; };
		export filter { policy_TRANSIT__OUT_1(); reject; };
		import limit 1000000 action disable;
	};
	ipv6 {
		table master6;
		import filter { policy_TRANSIT_mIN_d1_1(); reject; };
		export filter { policy_TRANSIT__OUT_1(); reject; };
	};
}
protocol bgp bgp_2001_db8_1__1 {
	vrf default;
	disabled;
	local 2001:db8:1::2 as 65000;
	neighbor 2001:db8:1::1 as 64501;
	multihop 2;
	hold time 30;
	authentication md5;
	password "s3cret";
	ipv6 {
		table master6;
		import filter { policy_TRANSIT_mIN_d1_1(); reject; };
		export filter { policy_TRANSIT__OUT_1(); reject; };
	};
}
protocol bgp bgp_192_0_2_2 {
	vrf default;
	local 192.0.2.1 as 65000;
	neighbor 192.0.2.2 as 65000;
	passive;
	rr client;
	ipv4 {
		table master4;
		import all;
		export where source = RTS_BGP;
		next hop self;
	};
}
protocol bgp bgp_fe80__2_on_eth0 {
	vrf default;
	local as 65000;
	neighbor fe80::2 as 64502;
	interface "eth0";
	direct;
	ipv6 {
		table master6;
		import none;
		export none;
	};
}
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestRenderSessionOptions(t *testing.T) {
	const own = "routing-options { router-id 1.1.1.1; autonomous-system 65000; } policy-options { policy-statement P { term all { then accept; } } } "
	got := Render(parse(t, own+`protocols { bgp {
  group transit { type external; peer-as 64500; import P; export P; role customer; role-strict; ttl-security; multihop 2; local-address 192.0.2.9; bfd; bfd-interval 100;
    graceful-restart enable; graceful-restart-time 60; remove-private-as; enforce-first-as; extended-messages; keep-filtered; local-as 65100;
    neighbor 192.0.2.1 { port 1179; hold-time 9; keepalive-time 3; connect-retry-time 5; allow-own-as 2;
      family inet { prefix-limit 10; receive-limit 20; prefix-limit-action block; add-path both; extended-next-hop; } } }
  group rs { type external; route-server-client; peer-as 64501; graceful-restart disable; role rs-server; neighbor 192.0.2.2; }
} }`))
	want := `protocol bgp bgp_192_0_2_1 {
	vrf default;
	local 192.0.2.9 as 65100;
	neighbor 192.0.2.1 port 1179 as 64500;
	multihop 2;
	hold time 9;
	keepalive time 3;
	connect retry time 5;
	graceful restart time 60;
	allow local as 2;
	local role customer;
	graceful restart on;
	bfd { interval 100 ms; multiplier 3; };
	require roles on;
	ttl security on;
	enforce first as on;
	enable extended messages on;
	ipv4 {
		table master4;
		import filter { policy_P_1(); reject; };
		export filter { bgp_path.delete([ 64512..65534, 4200000000..4294967294 ]); policy_P_1(); reject; };
		receive limit 20 action block;
		import limit 10 action block;
		add paths on;
		extended next hop on;
		import keep filtered on;
	};
}
protocol bgp bgp_192_0_2_2 {
	vrf default;
	local as 65000;
	neighbor 192.0.2.2 as 64501;
	local role rs_server;
	graceful restart off;
	rs client;
	ipv4 {
		table master4;
		import none;
		export none;
	};
}
`
	_, sessions, _ := strings.Cut(got, "protocol bgp ")
	if sessions, _, _ = strings.Cut(sessions, "protocol bfd "); "protocol bgp "+sessions != want {
		t.Errorf("got:\n%s\nwant:\n%s", sessions, want)
	}
	if !strings.Contains(got, "protocol bfd bfd1 { vrf default; }\n") {
		t.Error("no BFD")
	}
	checkWithBird(t, got)
}

func TestListenRange(t *testing.T) {
	c := parse(t, `routing-options { router-id 1.1.1.1; autonomous-system 65000; } policy-options { policy-statement P { term all { then accept; } } }
protocols { bgp {
  group ix { type external; import P; export P; ttl-security; listen-range 192.0.2.0/24; listen-range 2001:db8::/64 { peer-as 65001; } neighbor 198.51.100.1 { peer-as 65002; } }
  group mesh { type internal; listen-range 10.0.0.0/8; } } }`)
	testutil.WantErrors(t, (&Feature{}).Validate(c))
	got := Render(c)
	for _, want := range []string{
		"protocol bgp bgp_range_192_0_2_0_24 {", "neighbor range 192.0.2.0/24 external;\n\tdynamic name \"bgp_range_192_0_2_0_24_\";",
		"neighbor range 2001:db8::/64 as 65001;", "neighbor range 10.0.0.0/8 as 65000;",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	checkWithBird(t, got)
	if p := fmt.Sprint(Peers(vrf.All(c)[0])); p != "[198.51.100.1/32 192.0.2.0/24 2001:db8::/64 10.0.0.0/8]" {
		t.Errorf("Peers = %s", p)
	}
}

func TestInstances(t *testing.T) {
	c := parse(t, `interfaces { eth1; eth2; }
policy-options { policy-statement ALL { term all { then { as-path-prepend 1; accept; } } } policy-statement DEF { term d { from { route-filter 0.0.0.0/0; } then accept; } } }
routing-options { router-id 1.1.1.1; autonomous-system 65000; }
protocols { bgp { group g { type external; peer-as 65001; neighbor 192.0.2.1; } } }
routing-instances {
  Cust-A { interface eth1; routing-options { autonomous-system 65100; static { 10.0.0.0/8 { discard; } } }
    protocols { bgp { group g { type external; bfd; peer-as 65001; import ALL; export ALL; neighbor 192.0.2.1; listen-range 2001:db8::/64; } } }
    import-from default { policy DEF; } import-from b { policy ALL; } }
  b { interface eth2; routing-options { router-id 2.2.2.2; } }
}`)
	testutil.WantErrors(t, (Feature{}).Validate(c))
	got := Render(c)
	for _, want := range []string{
		"ipv4 table vrf_Cust_mA__master4;", `protocol direct vrf_Cust_mA__direct1 { vrf "vrf-Cust-A"; ipv4 { table vrf_Cust_mA__master4; };`,
		"protocol bgp bgp_192_0_2_1 {\n\tvrf default;", "protocol bgp vrf_Cust_mA__bgp_192_0_2_1 {\n\tvrf \"vrf-Cust-A\";",
		"local as 65100;", "bgp_path.prepend(65100)", "protocol bgp vrf_Cust_mA__bgp_range_2001_db8___64 {",
		"protocol pipe vrf_Cust_mA__from_master4 { table vrf_Cust_mA__master4; peer table master4; import filter { policy_DEF",
		"protocol pipe vrf_Cust_mA__from_b__master6 { table vrf_Cust_mA__master6; peer table vrf_b__master6;",
		fmt.Sprintf("kernel table %d;", vrf.Table("Cust-A")), `protocol bfd vrf_Cust_mA__bfd1 { vrf "vrf-Cust-A"; }`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	checkWithBird(t, got)
	if p := Peers(vrf.All(c)[1]); len(p) != 2 {
		t.Errorf("peers %v", p)
	}
	testutil.WantErrors(t, (Feature{}).Validate(parse(t, `interfaces { eth1; } routing-instances { a { interface [ eth1 eth2 ]; import-from a { policy X; } }
  b { interface eth1; import-from c; protocols { bgp { group g { type internal; neighbor 192.0.2.1; } } } } B; default; Default; }`)),
		"a interface eth2: is not configured", "a import-from a: is not another", "b interface eth1: is already in instance a",
		"b protocols bgp: needs routing-options router-id", "b protocols bgp: needs routing-options autonomous-system", "b import-from c: is not another", "b import-from c: needs a policy",
		"instances B: differs from b only in capital letters", "instances default: this name is reserved", "instances Default: this name is reserved")
}

func TestRenderKernelAndRPKI(t *testing.T) {
	got := Render(parse(t, `policy-options {
  policy-statement FIB { parameter max { default 24; }
    term small { from { route-filter 0.0.0.0/0 { upto $max; } } then accept; }
    term rest { from family inet; then reject; } }
  policy-statement SAFE { term invalid { from rpki invalid; then reject; } }
}
routing-options { forwarding-table { export [ FIB(max=22) SAFE ]; source-address [ 192.0.2.1 2001:db8::1 ]; multipath 4; check-interval 3600; }
  rpki { server a-1 { address 192.0.2.9; port 3323; } server b { address 2001:db8::9; } } }`))
	for _, want := range []string{
		"protocol kernel kernel4 { merge paths on limit 4; scan time 3600; ipv4 { table master4; import none; export filter { if proto = \"direct1\" then reject; krt_prefsrc = 192.0.2.1; policy_FIB_1(); policy_SAFE_1(); accept; }; }; }",
		"krt_prefsrc = 2001:db8::1; policy_FIB_1();", "{0,22}",
		"(net.type = NET_IP4 && roa_check(rpki4, net, bgp_path.last) = ROA_INVALID)",
		"protocol rpki rpki_a_m1 {\n\tmax version 1;\n\tdescription \"a-1\";", "remote 192.0.2.9 port 3323;", "remote 2001:db8::9 port 323;",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	checkWithBird(t, got)
}

// checkWithBird has the real daemon parse a configuration.
func checkWithBird(t *testing.T, conf string) {
	t.Helper()
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	d := bird.Daemon{Config: filepath.Join(t.TempDir(), "bird.configured")}
	if err := d.Check(context.Background(), conf); err != nil {
		t.Errorf("%v\n%s", err, conf)
	}
}

func TestValidate(t *testing.T) {
	const own = "routing-options { router-id 1.1.1.1; autonomous-system 65000; } "
	bgp := func(group string) string { return own + "protocols { bgp { group G { " + group + " } } }" }
	term := func(s string) string {
		return "policy-options { policy-statement P { term T { " + s + " } } }"
	}
	static := func(s string) string { return "routing-options { static { " + s + " } }" }
	tests := map[string]struct {
		in   string
		want []string
	}{
		"full":                  {full, nil},
		"empty":                 {"", nil},
		"bgp needs id and as":   {"protocols { bgp { group G { type internal; } } }", []string{"router-id", "autonomous-system"}},
		"zero id":               {"routing-options { router-id 0.0.0.0; }", []string{"must not be 0.0.0.0"}},
		"no peer-as":            {bgp("type external; neighbor 192.0.2.1;"), []string{"missing peer-as"}},
		"own as external":       {bgp("type external; neighbor 192.0.2.1 { peer-as 65000; }"), []string{"the group is external"}},
		"foreign as internal":   {bgp("type internal; neighbor 192.0.2.1 { peer-as 65001; }"), []string{"must be the own AS"}},
		"rr external":           {bgp("type external; route-reflector-client; neighbor 192.0.2.1 { peer-as 65001; }"), []string{"needs an internal group"}},
		"role internal":         {bgp("type internal; role peer; neighbor 192.0.2.1;"), []string{"role is for external"}},
		"bfd multihop":          {bgp("type internal; bfd; neighbor 192.0.2.1;"), []string{"needs a local-address"}},
		"strict without role":   {bgp("type external; role-strict; peer-as 1; neighbor 192.0.2.1;"), []string{"needs a role"}},
		"slow keepalive":        {bgp("type internal; hold-time 9; neighbor 192.0.2.1 { keepalive-time 9; }"), []string{"shorter than the hold-time of 9 s"}},
		"two sources":           {"routing-options { forwarding-table { source-address [ 192.0.2.1 192.0.2.2 ]; } }", []string{"only one per address family"}},
		"rpki without server":   {"policy-options { policy-statement P { term T { from rpki valid; then accept; } } }", []string{"needs a server"}},
		"rpki refresh":          {"routing-options { rpki { server a { address 192.0.2.9; refresh-time 7200; } } }", []string{"server a: refresh-time must be shorter than the expire-time of 7200 s"}},
		"rpki retry":            {"routing-options { rpki { server a { address 192.0.2.9; retry-time 700; expire-time 600; } } }", []string{"retry-time must be shorter than the expire-time of 600 s"}},
		"peer in kernel":        {own + "policy-options { policy-statement P { term T { from { prefix-list AS$peer-as; } then accept; } } } routing-options { forwarding-table { export P; } }", []string{`"AS0" is not defined`}},
		"multihop internal":     {bgp("type internal; multihop 3; neighbor 192.0.2.1;"), []string{"multihop is for external"}},
		"family of local":       {bgp("type internal; local-address 192.0.2.1; neighbor 2001:db8::1;"), []string{"another address family"}},
		"ll without if":         {bgp("type internal; neighbor fe80::1;"), []string{"interface must be given"}},
		"zone and interface":    {bgp("type internal; neighbor fe80::1%eth1 { interface eth1; }"), []string{"given twice"}},
		"ll with two passwords": {bgp("type internal; neighbor fe80::1%eth1 { authentication-key a; } neighbor fe80::1%eth2;"), []string{"need the same authentication-key"}},
		"same neighbor twice":   {bgp("type internal; neighbor fe80::1%eth1; neighbor fe80::1 { interface eth1; }"), []string{"already in group G"}},
		"same ll on two links":  {bgp("type internal; neighbor fe80::1%eth1; neighbor fe80::1%eth2.7;"), nil},
		"if without ll":         {bgp("type internal; neighbor 192.0.2.1 { interface eth0; }"), []string{"only for them"}},
		"duplicate neighbor": {own + "protocols { bgp { group A { type internal; neighbor 192.0.2.1; } group B { type internal; neighbor 192.0.2.1; } } }",
			[]string{"already in group A"}},
		"static nothing":        {static("10.0.0.0/8;"), []string{"exactly one"}},
		"static two":            {static("10.0.0.0/8 { discard; next-hop 192.0.2.1; }"), []string{"exactly one"}},
		"static mixed family":   {static("10.0.0.0/8 { next-hop 2001:db8::1; }"), []string{"another address family"}},
		"backup alone":          {static("10.0.0.0/8 { backup 1 { next-hop 192.0.2.1; } }"), nil},
		"backup nothing":        {static("10.0.0.0/8 { discard; backup 1; }"), []string{"10.0.0.0/8 backup 1: needs exactly one"}},
		"backup family":         {static("10.0.0.0/8 { backup 2 { next-hop 2001:db8::1; } }"), []string{"backup 2: next-hop 2001:db8::1 has another address family"}},
		"backup ll":             {static("::/0 { discard; backup 1 { next-hop fe80::1; } }"), []string{"needs an interface"}},
		"check nothing":         {static("10.0.0.0/8 { discard; check { enable; } }"), []string{"no gateway to check"}},
		"check without enable":  {static("10.0.0.0/8 { next-hop 192.0.2.1; check { interval 2; } }"), []string{"no effect without enable"}},
		"check of an interface": {static("10.0.0.0/8 { interface wg0; check { enable; } }"), []string{"needs an address"}},
		"check through wg":      {static("10.0.0.0/8 { interface wg0; check { enable; address 10.99.0.2; } }"), nil},
		"check family":          {static("10.0.0.0/8 { interface wg0; check { enable; address 2001:db8::1; } }"), []string{"another address family"}},
		"check two hops":        {static("10.0.0.0/8 { next-hop [ 192.0.2.1 192.0.2.2 ]; check { enable; address 1.1.1.1; } }"), []string{"single next-hop"}},
		"check could loop":      {static("0.0.0.0/0 { next-hop 192.0.2.1; check { enable; address 1.1.1.1; } }"), []string{"needs a static route 1.1.1.1/32 of its own with next-hop 192.0.2.1"}},
		"check other way":       {static("0.0.0.0/0 { next-hop 192.0.2.1; check { enable; address 1.1.1.1; } } 1.1.1.1/32 { next-hop 192.0.2.2; }"), []string{"of its own"}},
		"check own way":         {static("0.0.0.0/0 { next-hop 192.0.2.1; check { enable; address 1.1.1.1; } } 1.1.1.1/32 { next-hop 192.0.2.1; }"), nil},
		"check backup":          {static("0.0.0.0/0 { backup 2 { discard; check { enable; } } }"), []string{"backup 2: there is no gateway"}},
		"static ll":             {static("::/0 { next-hop fe80::1; }"), []string{"needs an interface"}},
		"empty as-path":         {"policy-options { as-path C; }", []string{"has no path"}},
		"no action":             {term("from { protocol bgp; }"), []string{"has no action"}},
		"accept and reject":     {term("then { accept; reject; }"), []string{"exclude each other"}},
		"prepend needs as":      {term("then { as-path-prepend 1; }") + " routing-options { forwarding-table { export P; } }", []string{"needs routing-options autonomous-system"}},
		"match and upto":        {term("from { route-filter 10.0.0.0/8 { match exact; upto 9; } } then accept;"), []string{"match and upto"}},
		"upto too short":        {term("from { route-filter 10.0.0.0/8 { upto 7; } } then accept;"), []string{"from 8 to 32"}},
		"upto too long":         {term("from { route-filter 10.0.0.0/8 { upto 33; } } then accept;"), []string{"from 8 to 32"}},
		"longer than host":      {term("from { route-filter 10.0.0.1/32 { match longer; } } then accept;"), []string{"nothing is longer"}},
		"empty community":       {"policy-options { community C; }", []string{"has no members"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			testutil.WantErrors(t, Feature{}.Validate(parse(t, tt.in)), tt.want...)
		})
	}
}

type fakeDaemon struct{ checked, configured string }

func (f *fakeDaemon) Check(_ context.Context, c string) error {
	f.checked = c
	return errors.New("check")
}
func (f *fakeDaemon) Configure(_ context.Context, c string) error {
	f.configured = c
	return errors.New("configure")
}

func TestFeaturePassesErrorsOn(t *testing.T) {
	d := &fakeDaemon{}
	f, c := Feature{Daemon: d, SetStations: func([]relay.Target) {}}, parse(t, full)
	if f.Check(context.Background(), c) == nil || f.Apply(context.Background(), c) == nil {
		t.Error("error lost")
	}
	if d.checked != Render(c) || d.configured != Render(c) {
		t.Error("wrong configuration passed")
	}
}

// TestRealBird lets the BIRD parser judge the output.
func TestRealBird(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("bird is not installed (make test)")
	}
	d := bird.Daemon{Config: filepath.Join(t.TempDir(), "bird.configured")}
	for _, text := range []string{"", full, policies} {
		conf := Render(parse(t, text))
		if err := (Feature{Daemon: d, SetStations: func([]relay.Target) {}}).Check(context.Background(), parse(t, text)); err != nil {
			t.Errorf("%v\n%s", err, conf)
		}
	}
	if err := d.Check(context.Background(), "bogus"); err == nil || !strings.Contains(err.Error(), "syntax error") {
		t.Errorf("err = %v", err)
	}
}

// TestNameForBIRD: BIRD restarts sessions if its name changes, so this is not that of the system.
func TestNameForBIRD(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("bird is not installed (make test)")
	}
	d := run(t, Render(parse(t, full)))
	eventually(t, "the name", "axion", func() string {
		c, err := net.Dial("unix", d.Socket)
		if err != nil {
			return err.Error()
		}
		defer func() { _ = c.Close() }()
		_, _ = io.WriteString(c, "show status\n")
		for s := bufio.NewScanner(c); s.Scan(); {
			if _, name, ok := strings.Cut(s.Text(), "Hostname is "); ok {
				return name
			}
		}
		return ""
	})
}

// Stations learn which instance a session is in, if there is a number for it.
func TestLabelsForBMP(t *testing.T) {
	c := parse(t, `routing-options { bmp { station a { address 192.0.2.1; } } }
routing-instances { red { route-distinguisher 65000:1; } blue { route-distinguisher 192.0.2.1:2; } green; }`)
	want := relay.Station{Name: "a", Address: netip.MustParseAddrPort("192.0.2.1:11019"), Labels: "blue=192.0.2.1:2 red=65000:1"}
	if l := stations(c, unknown); len(l) != 1 || l[0].Station != want {
		t.Errorf("got %v", l)
	}
	if got := Render(c); !strings.Contains(got, "station address ip "+want.Listen().String()+" port 11019;") {
		t.Errorf("not through the relay:\n%s", got)
	}
	testutil.WantErrors(t, Feature{}.Validate(parse(t, "routing-instances { red { route-distinguisher 65000:1; } blue { route-distinguisher 65000:1; } }")),
		"routing-instances blue route-distinguisher 65000:1: is already that of red")
}

// A neighbor that changes one setting of a family keeps the limits of the group.
func TestFamilySettingsOfTheGroup(t *testing.T) {
	got := Render(parse(t, `routing-options { router-id 192.0.2.1; autonomous-system 65000; }
protocols { bgp { group g { type external; peer-as 65001;
  family inet { prefix-limit 10; receive-limit 50; prefix-limit-action block; advertise-limit 5; } family inet6 { prefix-limit 7; }
  neighbor 192.0.2.2 { family inet { add-path receive; prefix-limit 20; } } } } }`))
	for _, want := range []string{"receive limit 50 action block;", "import limit 20 action block;", "export limit 5 action disable;", "add paths rx;"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "import limit 7 ") {
		t.Error("the neighbor has chosen its families")
	}
}

func TestRenderBMP(t *testing.T) {
	c := testutil.Config(t, append(Feature{}.Schema(), &schema.Node{Name: "system", Help: "h", Children: []*schema.Node{
		{Name: "host-name", Help: "h", Kind: schema.Leaf, Type: schema.Text}}}),
		`system { host-name r1; }
routing-instances { mgmt; }
protocols { bgp { group g { type internal; neighbor 192.0.2.9; } } }
routing-options { router-id 1.1.1.1; autonomous-system 65000; rpki { server x { address 192.0.2.5; routing-instance mgmt; } server y { address 192.0.2.6; routing-instance default; } } bmp { station a-1 { address 2001:db8::1; routing-instance mgmt; } station b { address 192.0.2.1; port 1790; local-address 192.0.2.2; monitor [ pre-policy post-policy ]; buffer-limit 64; } } }`)
	got := Render(c)
	relayed := relay.Station{Name: "a-1", Instance: "mgmt", Address: netip.MustParseAddrPort("[2001:db8::1]:11019")}
	direct := relay.Station{Name: "b", Address: netip.MustParseAddrPort("192.0.2.1:1790"), Local: netip.MustParseAddr("192.0.2.2")}
	want := []relay.Target{
		{Station: relayed, Host: "2001:db8::1", Monitor: []string{"post-policy"}, BufferLimit: 1024},
		{Station: direct, Host: "192.0.2.1", Monitor: []string{"pre-policy", "post-policy"}, BufferLimit: 64},
	}
	if l := stations(c, unknown); !reflect.DeepEqual(l, want) {
		t.Errorf("stations: %+v", l)
	}
	for _, want := range []string{
		"protocol bmp bmp_a_m1 {\n\tdescription \"a-1\";\n\tvrf default;\n\tstation address ip " + relayed.Listen().String() + " port 11019;\n\tsystem name \"r1\";\n\tsystem description \"axion\";\n\tmonitoring rib in post_policy;\n\ttx buffer limit 1024;\n}",
		"protocol rpki rpki_x {\n\tmax version 1;\n\tdescription \"x\";\n\tvrf \"vrf-mgmt\";", "protocol rpki rpki_y {\n\tmax version 1;\n\tdescription \"y\";\n\tvrf default;",
		"protocol bmp bmp_b {\n\tdescription \"b\";\n\tvrf default;",
		"\t\timport table on;", "\tstation address ip " + direct.Listen().String() + " port 11019;", "\tmonitoring rib in pre_policy;\n\tmonitoring rib in post_policy;\n\ttx buffer limit 64;\n}",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	checkWithBird(t, got)
}

func TestLearnedRoutesStayPrivate(t *testing.T) {
	for _, where := range []string{"family inet { dhcp; }", "unit 7 { vlan-id 7; family inet { dhcp; } }"} {
		c := testutil.Config(t, append(Feature{}.Schema(), interfaces.Feature{}.Schema()...), `interfaces { eth0 { `+where+` } }
policy-options { policy-statement ALL { term all { then accept; } } }
routing-options { router-id 1.1.1.1; autonomous-system 65000; }
protocols { bgp { group g { type external; peer-as 65001; export ALL; neighbor 192.0.2.1; } } }`)
		got := Render(c)
		for _, want := range []string{"kernel4 { learn; scan time 900; ipv4 { table master4; import where krt_source ~ [ 16, 9 ];", "kernel6 { scan time 900; ipv6 { table master6; import none;",
			"export filter { if source = RTS_INHERIT then reject; policy_ALL"} {
			if !strings.Contains(got, want) {
				t.Errorf("missing %q in\n%s", want, got)
			}
		}
		checkWithBird(t, got)
	}
}

// TestNoTransitByAccident: a session without policies must not leak routes.
func TestNoTransitByAccident(t *testing.T) {
	got := Render(parse(t, `routing-options { router-id 1.1.1.1; autonomous-system 65000; }
protocols { bgp { group up { type external; peer-as 65001; neighbor 192.0.2.1; } group core { type internal; neighbor 192.0.2.2; } } }`))
	_, up, _ := strings.Cut(got, "protocol bgp bgp_192_0_2_1 ")
	up, core, _ := strings.Cut(up, "protocol bgp bgp_192_0_2_2 ")
	if !strings.Contains(up, "import none;\n\t\texport none;") {
		t.Errorf("external:\n%s", up)
	}
	if !strings.Contains(core, "import all;\n\t\texport where source = RTS_BGP;") {
		t.Errorf("internal:\n%s", core)
	}
	checkWithBird(t, got)
}

func TestSourceInterfaceAndRareOptions(t *testing.T) {
	const base = `interfaces { dum0 { family inet { address 10.0.0.1/32; } family inet6 { address fe80::9/64; address 2001:db8::1/128; } } eth5 { unit 7 { vlan-id 7; family inet { address 10.0.0.9/32; } } } }
routing-options { router-id 10.0.0.1; autonomous-system 65000; }
`
	got := Render(parse(t, base+`protocols { bgp {
  group core { type internal; local-interface dum0; route-reflector-client; cluster-id 1.2.3.4; bfd; long-lived-graceful-restart-time 3600;
    neighbor 10.0.0.2; neighbor 2001:db8::2; neighbor 10.0.0.3 { local-address 10.0.0.8; } }
  group rs { type external; peer-as 65001; next-hop-unchanged; multihop 3; local-interface dum0; neighbor 10.0.0.4 { local-interface eth5.7; family inet { advertise-limit 10; } } }
} }`))
	for _, want := range []string{
		"local 10.0.0.1 as 65000;\n\tneighbor 10.0.0.2 as", "local 2001:db8::1 as 65000;\n\tneighbor 2001:db8::2 as",
		"local 10.0.0.8 as 65000;\n\tneighbor 10.0.0.3 as", "local 10.0.0.9 as 65000;\n\tneighbor 10.0.0.4 as",
		"rr cluster id 1.2.3.4;", "long lived graceful restart on;\n\tlong lived stale time 3600;",
		"next hop keep;", "export limit 10 action disable;",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	checkWithBird(t, got)

	for _, tt := range []struct{ bgp, want string }{
		{"group g { type internal; local-interface eth5.7; neighbor 2001:db8::2; }", "no fitting address"},
		{"group g { type internal; local-interface dum7; neighbor 10.0.0.2; }", "no fitting address"},
		{"group g { type internal; local-interface dum0; local-address 10.0.0.1; neighbor 10.0.0.2; }", "exclude each other"},
		{"group g { type internal; cluster-id 1.1.1.1; neighbor 10.0.0.2; }", "needs route-reflector-client"},
		{"group g { type external; peer-as 1; next-hop-self; next-hop-unchanged; neighbor 10.0.0.2; }", "exclude each other"},
		{"group g { type internal; next-hop-unchanged; neighbor 10.0.0.2; }", "for external groups"},
	} {
		testutil.WantErrors(t, Feature{}.Validate(parse(t, base+"protocols { bgp { "+tt.bgp+" } }")), tt.want)
	}
}

// TestHeldForWantOfMemory: sessions stay down, everything else goes on.
func TestHeldForWantOfMemory(t *testing.T) {
	c := parse(t, `routing-options { router-id 192.0.2.1; autonomous-system 65000; static { 198.51.100.0/24 { discard; } } rpki { server a { address 192.0.2.9; } } }
protocols { bgp { group g { type internal; neighbor 192.0.2.2; listen-range 203.0.113.0/24; } } }`)
	got := render(c, true, unknown, answering, nil, unknown)
	if strings.Count(got, "\tdisabled;") != 3 || !strings.Contains(got, "198.51.100.0/24") {
		t.Errorf("rendered:\n%s", got)
	}
	if strings.Contains(Render(c), "disabled") {
		t.Error("disabled without a reason")
	}
}

type book map[string]netip.Addr

func (book) Configure([]string) {}

func (b book) Address(name string) netip.Addr { return b[name] }

func TestServerNames(t *testing.T) {
	d := &fakeDaemon{}
	var relayed []relay.Target
	f := Feature{Daemon: d, SetStations: func(l []relay.Target) { relayed = l }, Names: book{"known.example.net": netip.MustParseAddr("2001:db8::5")}}
	c := parse(t, `routing-options { rpki { server a { address known.example.net; } server b { address unknown.example.net; port 3323; } server c { address 192.0.2.1; } server off { address off.example.net; disable; } }
  bmp { station d { address known.example.net; } station e { address bmp.example.net; } station f { address known.example.net; routing-instance mgmt; } station g { address bmp.example.net; routing-instance mgmt; } } }
routing-instances { mgmt { interface eth9; } }
interfaces { eth9 { disable; } }`)
	_ = f.Apply(context.Background(), c) // the fake always fails
	for _, want := range []string{"protocol rpki rpki_a {\n\tmax version 1;\n\tdescription", "remote 2001:db8::5 port 323;",
		"protocol rpki rpki_b {\n\tdisabled;\n", "remote \"unknown.example.net\" port 3323;", "protocol rpki rpki_c {\n\tmax version 1;\n\tdescription",
		"description \"e\";\n\tvrf default;\n\tdisabled;", "description \"g\";\n\tvrf default;\n\tdisabled;"} {
		if !strings.Contains(d.configured, want) {
			t.Errorf("missing %q in\n%s", want, d.configured)
		}
	}
	if got := serverNames(c); !slices.Equal(got, []string{"known.example.net", "unknown.example.net", "known.example.net", "bmp.example.net", "known.example.net", "bmp.example.net"}) {
		t.Errorf("names %q", got)
	}
	if len(relayed) != 4 || relayed[2].Name != "f" || relayed[2].Address.String() != "[2001:db8::5]:11019" || relayed[1].Address.IsValid() || relayed[1].Host != "bmp.example.net" {
		t.Errorf("relayed %+v", relayed)
	}
	checkWithBird(t, d.configured)
}

func TestNeighborType(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1": "192.0.2.1", "FE80::1": "fe80::1", "FE80::1%eth1": "fe80::1%eth1", "fe80::1%eth1.20": "fe80::1%eth1.20",
		"2001:db8::1%eth1": "", "192.0.2.1%eth1": "", "fe80::1%": "", "fe80::1%bogus": "", "fe80::1%eth1;": "", "%eth1": "",
	} {
		if got, err := neighborType.Parse(in); got != want && err == nil || (err == nil) != (want != "") {
			t.Errorf("%s: %q, %v", in, got, err)
		}
	}
}

// TestPreferredAddresses: BIRD speaks from the own addresses of a router, not from those
// that it shares with another one.
func TestPreferredAddresses(t *testing.T) {
	c := testutil.Config(t, slices.Concat(Feature{}.Schema(), interfaces.Feature{}.Schema(), vrrp.Feature{}.Schema()), `interfaces {
  eth1 { family inet { address 192.0.2.2/24; } family inet6 { address 2001:db8::2/64; } unit 5 { vlan-id 5; family inet6 { address fe80::5/64; } } } eth2 { family inet { address 198.51.100.2/24; } } }
protocols { vrrp { interface eth1 { group 1 { virtual-address 192.0.2.1; } } interface eth1.5 { group 1 { virtual-address fe80::1; } } } }`)
	kernel := func(string) netip.Addr { return netip.MustParseAddr("fe80::9") }
	got := render(c, false, unknown, answering, nil, kernel)
	want := `protocol device { interface "eth1" { preferred 192.0.2.2; preferred 2001:db8::2; preferred fe80::9; }; interface "eth1.5" { preferred fe80::5; }; }`
	if !strings.Contains(got, want) {
		t.Errorf("missing %q in\n%s", want, got)
	}
	if got := Render(c); strings.Contains(got, "fe80::9") || !strings.Contains(got, "preferred 192.0.2.2;") {
		t.Error(got)
	}
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("bird is not installed (make test)")
	}
	dir := t.TempDir()
	if err := (bird.Daemon{Config: filepath.Join(dir, "bird.conf")}).Check(t.Context(), got); err != nil {
		t.Error(err)
	}
}
