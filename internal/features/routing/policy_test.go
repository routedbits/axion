package routing

import (
	"context"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/testutil"
)

const policies = `
routing-options { router-id 192.0.2.1; autonomous-system 65000; }
policy-options {
  prefix-list OURS { prefix [ 10.0.0.0/8 2001:db8::/32 ]; }
  prefix-list NONE;
  prefix-list AS65001 { prefix 172.16.0.0/16; }
  prefix-list AS65002 { prefix 172.17.0.0/16; }
  community BLUE { members [ 65000:1 65000:1:2 ]; }
  community ALL-OURS { members [ 65000:* 65000:*:* ]; }
  community DROP-ME { members blackhole; }
  as-path VIA-X { path [ "* 65100 *" "65200 64512..65534 +" ]; }
  variable default-pref { value 150; }
  policy-statement SANITIZE {
    term own { from { prefix-list OURS; } then reject; }
    term none { from { prefix-list NONE; } then reject; }
    term scrub { then { community { delete ALL-OURS; } } }
  }
  policy-statement CUSTOMER-IN {
    parameter pref { default 200; }
    parameter tag;
    term clean { then { apply SANITIZE; } }
    term own { from { prefix-list AS$peer-as; neighbor-as $peer-as; } then { local-preference $pref; community { add $tag; } accept; } }
  }
  policy-statement KITCHEN-SINK {
    term match {
      from { protocol [ bgp static ]; family inet; as-path VIA-X; as-path-length 1-5; next-hop [ 192.0.2.0/24 2001:db8::/32 ];
        local-preference 100; metric 0-10; route-filter 0.0.0.0/0 { upto 24; } }
      except { community DROP-ME; origin-as [ 65001 65002 ]; route-filter 10.0.0.0/8 { match longer; } }
      then { metric +5; local-preference -300; next-hop 192.0.2.9; as-path-prepend 2; community { set BLUE; } accept; }
    }
  }
}
protocols { bgp { group customers { type external; import CUSTOMER-IN(tag=BLUE); export KITCHEN-SINK;
  neighbor 192.0.2.11 { peer-as 65001; }
  neighbor 192.0.2.12 { peer-as 65002; import CUSTOMER-IN(tag=BLUE,pref=$default-pref); }
  neighbor 192.0.2.13 { peer-as 65002; import CUSTOMER-IN(tag=BLUE,pref=150); }
} } }`

func TestCompiledPolicies(t *testing.T) {
	c := parse(t, policies)
	testutil.WantErrors(t, append(config.Validate(c), Feature{}.Validate(c)...))
	got := Render(c)
	for _, want := range []string{
		// The group's policy adapts to the neighbor, down to the prefix list.
		`function policy_CUSTOMER_mIN_1()
{
	# term clean
	if true then {
		policy_SANITIZE_1();
	}
	# term own
	if ((net.type = NET_IP4 && net ~ [ 172.16.0.0/16 ])) && bgp_path.first ~ [ 65001 ] then {
		bgp_local_pref = 200;
		bgp_community.add((65000,1));
		bgp_large_community.add((65000,1,2));
		accept;
	}
}`,
		"net ~ [ 172.17.0.0/16 ])) && bgp_path.first ~ [ 65002 ] then {\n\t\tbgp_local_pref = 150;",
		`	# term own
	if ((net.type = NET_IP4 && net ~ [ 10.0.0.0/8 ]) || (net.type = NET_IP6 && net ~ [ 2001:db8::/32 ])) then {
		reject;
	}
	# term none
	if false then {
		reject;
	}
	# term scrub
	if true then {
		bgp_community.delete([ (65000,*) ]);
		bgp_large_community.delete([ (65000,*,*) ]);
	}`,
		"(bgp_path ~ [= * 65100 * =] || bgp_path ~ [= 65200 64512..65534 + =])",
		"!(((net.type = NET_IP4 && net ~ [ 10.0.0.0/8{9,32} ]))) && !((bgp_community ~ [ (65535,666) ])) && !(bgp_path.last ~ [ 65001, 65002 ])",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing:\n%s\nin:\n%s", want, got)
		}
	}
	for name, n := range map[string]int{"policy_CUSTOMER_mIN": 2, "policy_SANITIZE": 1, "policy_KITCHEN_mSINK": 1} {
		if c := strings.Count(got, "function "+name); c != n {
			t.Errorf("%d functions for %s, want %d: equal uses must share one", c, name, n)
		}
	}
}

func TestPolicyErrors(t *testing.T) {
	const own = "routing-options { router-id 1.1.1.1; autonomous-system 65000; } "
	pol := func(s string) string {
		return "policy-options { community C { members 1:1; } community W { members 1:*; } " + s + " }"
	}
	use := func(call, s string) string {
		return own + "protocols { bgp { group G { type external; neighbor 192.0.2.1 { peer-as 65001; import " + call + "; } } } } " + pol(s)
	}
	term := func(s string) string { return "policy-statement P { term T { " + s + " } }" }
	tests := map[string]struct {
		in   string
		want []string
	}{
		"undefined variable":       {pol(term("then { metric $nope; }")), []string{"term T: variable $nope is not defined"}},
		"reserved parameter":       {pol("policy-statement P { parameter peer-as; }"), []string{"parameter peer-as: this name is predefined"}},
		"reserved variable":        {pol("variable local-as { value 1; }"), []string{"this name is predefined"}},
		"bad default":              {pol("policy-statement P { parameter x { default abc; } term T { then { metric $x; } } }"), []string{`metric $x: "abc" is not a valid`}},
		"set wildcard":             {pol(term("then { community { add W; } }")), []string{"community 1:*: a wildcard"}},
		"huge metric":              {pol(term("then { metric 9999999999; }")), []string{"too large"}},
		"errors come once":         {use("P", term("then { accept; reject; }")), []string{"exclude each other"}},
		"unknown argument":         {use("P(x=1)", term("then accept;")), []string{"192.0.2.1: import P(x=1): policy P has no parameter x"}},
		"missing argument":         {use("P", "policy-statement P { parameter x; }"), []string{"policy P needs a value for parameter x"}},
		"argument of a wrong type": {use("P(x=abc)", "policy-statement P { parameter x; term T { then { local-preference $x; } } }"), []string{`local-preference $x: "abc"`}},
		"argument names nothing":   {use("P(x=NOPE)", "policy-statement P { parameter x; term T { then { community { add $x; } } } }"), []string{`community "NOPE" is not defined`}},
		"bad route filter":         {use("P(x=10.0.0.1/8)", "policy-statement P { parameter x; term T { from { route-filter $x; } then accept; } }"), []string{"host bits"}},
		"circle": {use("A", "policy-statement A { term T { then { apply B; } } } policy-statement B { term T { then { apply A; } } }"),
			[]string{"in a circle: A -> B -> A"}},
		"nested argument": {use("A(v=7)", "policy-statement A { parameter v; term T { then { apply B(w=$v); } } } policy-statement B { parameter w; term T { then { as-path-prepend $w; } } }"), nil},
		"caller's parameters are private": {use("A(v=7)", "policy-statement A { parameter v; term T { then { apply B; } } } policy-statement B { parameter v; }"),
			[]string{"policy B needs a value for parameter v"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			testutil.WantErrors(t, Feature{}.Validate(parse(t, tt.in)), tt.want...)
		})
	}
}

func TestDanglingPolicyReference(t *testing.T) {
	c := parse(t, "policy-options { policy-statement P { term T { from { prefix-list AS$peer-as; } then { apply NOPE(x=1); } } } }")
	testutil.WantErrors(t, config.Validate(c), `policy-statement "NOPE" is not defined`)
}

func TestPolicyTypes(t *testing.T) {
	path := func(s string) (string, error) { return parsePath(s) }
	tests := []struct {
		parse    func(string) (string, error)
		in, want string // want "" means rejected
	}{
		{callType.Parse, "P", "P"},
		{callType.Parse, "P()", "P"},
		{callType.Parse, "P( a=1, b-c = X )", "P(a=1,b-c=X)"},
		{callType.Parse, "P(a=AS$peer-as)", "P(a=AS$peer-as)"},
		{callType.Parse, "P(a=1", ""},
		{callType.Parse, "P(a)", ""},
		{callType.Parse, "P(A=1)", ""},
		{callType.Parse, "P(a=1,a=2)", ""},
		{callType.Parse, "P(a=x;y)", ""},
		{param{schema1()}.Parse, "5", "5"},
		{param{schema1()}.Parse, "x", ""},
		{param{schema1()}.Parse, "$x", "$x"},
		{param{schema1()}.Parse, "$X", ""},
		{param{schema1()}.Parse, "$x;reject", ""},
		{bird.ParseCommunity, "65000:1", "65000:1"},
		{bird.ParseCommunity, "65000:*", "65000:*"},
		{bird.ParseCommunity, "65536:1:*", "65536:1:*"},
		{bird.ParseCommunity, "65536:*:*", "65536:*:*"},
		{bird.ParseCommunity, "65536:*:1", ""},
		{bird.ParseCommunity, "no-export", "65535:65281"},
		{bird.ParseCommunity, "*:1", ""},
		{bird.ParseCommunity, "65536:1", ""},
		{bird.ParseCommunity, "1", ""},
		{bird.ParseCommunity, "1:2:3:4", ""},
		{bird.ParseCommunity, "a:b", ""},
		{bird.ParseCommunity, "rt:65000:4294967295", "rt:65000:4294967295"},
		{bird.ParseCommunity, "rt:065000:*", "rt:65000:*"},
		{bird.ParseCommunity, "ro:65536:65535", "ro:65536:65535"},
		{bird.ParseCommunity, "ro:65536:65536", ""},
		{bird.ParseCommunity, "rt:192.0.2.1:100", "rt:192.0.2.1:100"},
		{bird.ParseCommunity, "rt:192.0.2.1:65536", ""},
		{bird.ParseCommunity, "rt:2001:db8:1", ""},
		{bird.ParseCommunity, "rt:*:1", ""},
		{bird.ParseCommunity, "rt:65000", ""},
		{bird.ParseCommunity, "rt:65000:1)", ""},
		{bird.ParseCommunity, "xx:65000:1", ""},
		{path, " * 65001  1..9 ? + ", "* 65001 1..9 ? +"},
		{path, "9..1", ""},
		{path, "=] || true", ""},
		{numberRange.Parse, "1-5", "1-5"},
		{numberRange.Parse, "5-1", ""},
	}
	for _, tt := range tests {
		if got, err := tt.parse(tt.in); got != tt.want && err == nil || (err == nil) != (tt.want != "") {
			t.Errorf("%q: %q, %v; want %q", tt.in, got, err, tt.want)
		}
	}
}

func schema1() interface {
	Parse(string) (string, error)
	Hint() string
} {
	return asn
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

// TestPolicySemantics runs routes through compiled policies in a real BIRD: a
// pipe filters static routes from one table to another.
func TestPolicySemantics(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("bird is not installed (make test)")
	}
	c := parse(t, `routing-options { autonomous-system 65000; } policy-options {
  prefix-list AS65001 { prefix [ 10.1.0.0/16 10.2.0.0/16 10.3.0.0/16 ]; }
  community BLUE { members [ 65000:1 65000:1:2 ]; }
  community OURS { members [ 65000:* 65000:*:* rt:65000:* ro:65536:7 rt:192.0.2.1:* ro:192.0.2.1:8 ]; }
  community TARGET { members [ rt:65001:5 rt:192.0.2.2:5 ]; }
  community TARGETS { members ro:192.0.2.3:*; }
  community OTHER { members 1:1; }
  community MIXED { members [ 65000:9 65000:9:9 ro:192.0.2.1:9 ]; }
  as-path GOOD { path "65001 *"; }
  policy-statement CLEAN {
    term bad { from { community BLUE; } except { prefix-list AS65001; } then reject; }
    term scrub { then { community { delete OURS; } } }
  }
  policy-statement IN { parameter pref;
    term clean { then { apply CLEAN; } }
    term target { from { community TARGET; } then { community { add MIXED; } } }
    term targets { from { community TARGETS; } then { community { set OTHER; } } }
    term short { from { as-path-length 1; as-path GOOD; } then { local-preference +$pref; metric -50; as-path-prepend 2; community { add BLUE; } accept; } }
    term mine { from { prefix-list AS$peer-as; } except { route-filter 10.2.0.0/16 { match orlonger; } } then { metric $pref; accept; } }
    term long { from { route-filter 10.0.0.0/8 { upto 12; } } then accept; }
  } }`)
	pc := newCompiler(c)
	fn := pc.compile("IN(pref=50)", map[string]string{"peer-as": "65001", "local-as": "65000", "peer-address": "192.0.2.1"}, func(f string, a ...any) { t.Errorf(f, a...) })
	const set = " { bgp_path.prepend(65001); bgp_community.add((65000,7)); bgp_community.add((3,3)); " +
		"bgp_ext_community.add((rt,65000,1)); bgp_ext_community.add((ro,65536,7)); bgp_ext_community.add((rt,192.0.2.1,77)); bgp_ext_community.add((ro,192.0.2.1,8)); bgp_ext_community.add((rt,65001,5)); }"
	conf := `router id 1.1.1.1; protocol device {} ipv4 table t_src; ipv4 table t_dst;
protocol static { ipv4 { table t_src; };
  route 10.1.0.0/16 blackhole` + set + `;
  route 10.2.0.0/16 blackhole;
  route 10.3.0.0/16 blackhole { bgp_med = 7; bgp_ext_community.add((rt,65001,6)); bgp_ext_community.add((ro,65001,5)); };
  route 10.16.0.0/12 blackhole { bgp_ext_community.add((ro,192.0.2.3,65535)); bgp_ext_community.add((rt,192.0.2.4,5)); bgp_community.add((2,2)); };
  route 10.4.0.0/16 blackhole;
  route 10.5.0.0/16 blackhole { bgp_community.add((65000,1)); bgp_path.prepend(65001); };
}
` + pc.out.String() + `
protocol pipe { table t_dst; peer table t_src; import filter { ` + fn + `(); reject; }; export none; }
`
	var got []string
	for _, r := range routesOf(t, conf, "t_dst", 3) {
		got = append(got, strings.Join([]string{r.Prefix, r.LocalPref, r.MED, r.ASPath, r.Communities, r.ExtendedCommunities}, "|"))
	}
	slices.Sort(got)
	want := []string{
		"10.1.0.0/16|150|0|65000 65000 65001|3:3 65000:9 65000:1 65000:9:9 65000:1:2|rt:65001:5 ro:192.0.2.1:9",
		"10.16.0.0/12||||1:1|ro:192.0.2.3:65535 rt:192.0.2.4:5",
		"10.3.0.0/16||50|||rt:65001:6 ro:65001:5",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

// routesOf runs a BIRD until a table has a number of routes, or for a second if there should be none.
func routesOf(t *testing.T, conf, table string, number int) (routes []*bird.Route) {
	t.Helper()
	dir := t.TempDir()
	d := bird.Daemon{Socket: filepath.Join(dir, "ctl"), Config: filepath.Join(dir, "bird.conf"), StartTimeout: 5 * time.Second}
	if err := d.Check(context.Background(), conf); err != nil {
		t.Fatalf("%v\n%s", err, conf)
	}
	probe := d
	probe.Socket, probe.StartTimeout = filepath.Join(dir, "none"), 0
	_ = probe.Configure(context.Background(), conf) // only writes the file
	cmd := exec.Command("bird", "-f", "-c", d.Config, "-s", d.Socket, "-P", filepath.Join(dir, "pid"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	for i := range 50 {
		time.Sleep(100 * time.Millisecond)
		page, err := d.Routes(context.Background(), bird.RouteQuery{Table: table, Family: bird.Inet})
		if err == nil {
			routes = page.Routes
		}
		if len(routes) >= number && (number > 0 || i >= 10) {
			break
		}
	}
	return routes
}
