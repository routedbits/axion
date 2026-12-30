package routing

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jvoss/axion/internal/bird"
	"github.com/jvoss/axion/internal/config"
	"github.com/jvoss/axion/internal/testutil"
)

func parse(t *testing.T, text string) *config.Node {
	t.Helper()
	return testutil.Config(t, Feature{}.Schema(), text)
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
		"route 0.0.0.0/0 via 192.0.2.254 via 192.0.2.253;",
		"route 10.0.0.0/8 blackhole;", "route 10.1.0.0/16 unreachable;",
		`route 10.2.0.0/16 via "wg0";`, `route ::/0 via fe80::1%'eth0';`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}

func TestRenderPolicy(t *testing.T) {
	c := parse(t, full)
	w := &writer{}
	for _, p := range c.Get("policy-options").Entries("policy-statement") {
		renderPolicy(w, c, p)
	}
	want := `function policy_TRANSIT_mIN_d1()
{
	# term own
	if ((net.type = NET_IP4 && net ~ [ 10.0.0.0/8 ]) || (net.type = NET_IP6 && net ~ [ 2001:db8::/32 ])) then {
		reject;
	}
	# term none
	if false then {
		reject;
	}
	# term long
	if ((net.type = NET_IP4 && net ~ [ 0.0.0.0/0{0,24}, 172.16.0.0/12{13,32} ]) || (net.type = NET_IP6 && net ~ [ ::/0{0,48} ])) then {
		bgp_local_pref = 200;
		bgp_med = 5;
		bgp_community = -empty-;
		bgp_large_community = ---empty---;
		bgp_community.add((65000,1));
		bgp_large_community.add((65000,1,2));
		accept;
	}
}
function policy_TRANSIT__OUT()
{
	# term own
	if source ~ [ RTS_STATIC, RTS_DEVICE ] && net.type = NET_IP4 && ((net.type = NET_IP4 && net ~ [ 10.0.0.0/8{8,32} ])) then {
		bgp_path.prepend(65000);
		bgp_path.prepend(65000);
		bgp_community.add((65000,1));
		bgp_large_community.add((65000,1,2));
		accept;
	}
	# term blue
	if ((65000,1) ~ bgp_community || (65000,1,2) ~ bgp_large_community) && bgp_path.last ~ [ 65001, 65002 ] then {
		bgp_community.delete((65000,1));
		bgp_large_community.delete((65000,1,2));
	}
	# term rest
	if true then {
		reject;
	}
}
`
	if w.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", w, want)
	}
}

func TestRenderNeighbors(t *testing.T) {
	_, got, _ := strings.Cut(Render(parse(t, full)), "protocol bgp ")
	want := `bgp_198_51_100_1 {
	description "ACME 'east'";
	local as 65000;
	neighbor 198.51.100.1 as 64500;
	multihop 2;
	hold time 30;
	authentication md5;
	password "s3cret";
	ipv4 {
		import filter { policy_TRANSIT_mIN_d1(); reject; };
		export filter { policy_TRANSIT__OUT(); reject; };
		import limit 1000000 action disable;
	};
	ipv6 {
		import filter { policy_TRANSIT_mIN_d1(); reject; };
		export filter { policy_TRANSIT__OUT(); reject; };
	};
}
protocol bgp bgp_2001_db8_1__1 {
	disabled;
	local 2001:db8:1::2 as 65000;
	neighbor 2001:db8:1::1 as 64501;
	multihop 2;
	hold time 30;
	authentication md5;
	password "s3cret";
	ipv6 {
		import filter { policy_TRANSIT_mIN_d1(); reject; };
		export filter { policy_TRANSIT__OUT(); reject; };
	};
}
protocol bgp bgp_192_0_2_2 {
	local 192.0.2.1 as 65000;
	neighbor 192.0.2.2 as 65000;
	passive;
	rr client;
	ipv4 {
		import all;
		export where source = RTS_BGP;
		next hop self;
	};
}
protocol bgp bgp_fe80__2 {
	local as 65000;
	neighbor fe80::2 as 64502;
	interface "eth0";
	direct;
	ipv6 {
		import none;
		export none;
	};
}
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestSymbolsDoNotCollide(t *testing.T) {
	seen := map[string]string{}
	for _, n := range []string{"a-b", "a.b", "a_b", "a_mb", "a_db", "a__b", "a-_b"} {
		s := symbol("p_", n)
		if o, dup := seen[s]; dup {
			t.Errorf("%s and %s both become %s", o, n, s)
		}
		seen[s] = n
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
		"full":                {full, nil},
		"empty":               {"", nil},
		"bgp needs id and as": {"protocols { bgp { group G { type internal; } } }", []string{"router-id", "autonomous-system"}},
		"zero id":             {"routing-options { router-id 0.0.0.0; }", []string{"must not be 0.0.0.0"}},
		"no peer-as":          {bgp("type external; neighbor 192.0.2.1;"), []string{"missing peer-as"}},
		"own as external":     {bgp("type external; neighbor 192.0.2.1 { peer-as 65000; }"), []string{"the group is external"}},
		"foreign as internal": {bgp("type internal; neighbor 192.0.2.1 { peer-as 65001; }"), []string{"must be the own AS"}},
		"rr external":         {bgp("type external; route-reflector-client; neighbor 192.0.2.1 { peer-as 65001; }"), []string{"needs an internal group"}},
		"multihop internal":   {bgp("type internal; multihop 3; neighbor 192.0.2.1;"), []string{"multihop is for external"}},
		"family of local":     {bgp("type internal; local-address 192.0.2.1; neighbor 2001:db8::1;"), []string{"another address family"}},
		"ll without if":       {bgp("type internal; neighbor fe80::1;"), []string{"interface must be given"}},
		"if without ll":       {bgp("type internal; neighbor 192.0.2.1 { interface eth0; }"), []string{"only for them"}},
		"duplicate neighbor": {own + "protocols { bgp { group A { type internal; neighbor 192.0.2.1; } group B { type internal; neighbor 192.0.2.1; } } }",
			[]string{"already in group A"}},
		"static nothing":      {static("10.0.0.0/8;"), []string{"exactly one"}},
		"static two":          {static("10.0.0.0/8 { discard; next-hop 192.0.2.1; }"), []string{"exactly one"}},
		"static mixed family": {static("10.0.0.0/8 { next-hop 2001:db8::1; }"), []string{"another address family"}},
		"static ll":           {static("::/0 { next-hop fe80::1; }"), []string{"needs an interface"}},
		"no action":           {term("from { protocol bgp; }"), []string{"has no action"}},
		"accept and reject":   {term("then { accept; reject; }"), []string{"exclude each other"}},
		"prepend needs as":    {term("then { as-path-prepend 1; }"), []string{"needs routing-options autonomous-system"}},
		"match and upto":      {term("from { route-filter 10.0.0.0/8 { match exact; upto 9; } } then accept;"), []string{"match and upto"}},
		"upto too short":      {term("from { route-filter 10.0.0.0/8 { upto 7; } } then accept;"), []string{"from 8 to 32"}},
		"upto too long":       {term("from { route-filter 10.0.0.0/8 { upto 33; } } then accept;"), []string{"from 8 to 32"}},
		"longer than host":    {term("from { route-filter 10.0.0.1/32 { match longer; } } then accept;"), []string{"nothing is longer"}},
		"empty community":     {"policy-options { community C; }", []string{"has no members"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			testutil.WantErrors(t, Feature{}.Validate(parse(t, tt.in)), tt.want...)
		})
	}
}

func TestParseCommunity(t *testing.T) {
	for in, want := range map[string]string{
		"65000:1": "65000:1", "65536:1:2": "65536:1:2", "65536:1": "", "1": "", "1:2:3:4": "", "1:2x": "", "1:2 3": "", "a:b": "",
	} {
		if got, err := parseCommunity(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q, %v", in, got, err)
		}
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
	f, c := Feature{d}, parse(t, full)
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
	d := bird.Daemon{Config: filepath.Join(t.TempDir(), "bird.conf")}
	for _, text := range []string{"", full} {
		conf := Render(parse(t, text))
		if err := (Feature{d}).Check(context.Background(), parse(t, text)); err != nil {
			t.Errorf("%v\n%s", err, conf)
		}
	}
	if err := d.Check(context.Background(), "bogus"); err == nil || !strings.Contains(err.Error(), "syntax error") {
		t.Errorf("err = %v", err)
	}
}
