package routing

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/maintenance"
)

const serviced = `routing-options { router-id 192.0.2.1; autonomous-system 65000; }
policy-options {
  community PROVIDER { members 64500:70; }
  policy-statement IN { parameter pref { default 300; } term a { then { local-preference $pref; accept; } } }
  policy-statement NESTED { term a { then { community { set ALL2; } accept; } } }
  policy-statement OUT { term a { then { apply NESTED; } } }
  community ALL2 { members 1:1; }
  policy-statement CUSTOMERS { term transit { from local-preference 300; then reject; } term rest { then accept; } }
  policy-statement TRANSIT { term a { from local-preference 250-350; then { local-preference +50; } } term b { from local-preference 350; then accept; } }
  policy-statement AGAIN { parameter pref { default 300; } term a { then { local-preference $pref; accept; } } }
  policy-statement VALID { term a { from rpki invalid; then reject; } }
  policy-statement PREPEND { term a { then { as-path-prepend 3; community { add PROVIDER; } } } }
}
interfaces { eth0 { family inet6; } }
protocols { bgp {
  group up { type external; peer-as 64500; import IN; export OUT; neighbor 192.0.2.2; neighbor 192.0.2.3 { maintenance { export PREPEND; } } listen-range 198.51.100.0/24; neighbor fe80::1%eth0; }
  group none { type external; peer-as 64501; neighbor 192.0.2.4; }
  group core { type internal; neighbor 192.0.2.5; neighbor 192.0.2.6 { next-hop-self; } neighbor 192.0.2.7 { export TRANSIT; } neighbor 192.0.2.10 { export TRANSIT; maintenance { export PREPEND; } } }
  group peers { type external; peer-as 64503; import IN(pref=150); export CUSTOMERS; neighbor 192.0.2.8 { import AGAIN; } neighbor 192.0.2.9 { import IN(pref=200); maintenance { import VALID; } } listen-range fe80::/64; }
} }
routing-options { rpki { server a { address 192.0.2.99; } } forwarding-table { export TRANSIT; } }
routing-instances { red { import-from default { policy TRANSIT; } protocols { bgp { maintenance { import PREPEND; } group x { type external; peer-as 64502; import IN; neighbor 192.0.2.2; } } } } }`

// protocol returns the part of a configuration for a neighbor, and the functions.
func protocol(conf, name string) string {
	_, s, _ := strings.Cut(conf, "protocol bgp "+name+" {")
	s, _, _ = strings.Cut(s, "\n}")
	return s
}

func TestDrain(t *testing.T) {
	c := parse(t, serviced)
	for _, err := range (Feature{}).Validate(c) {
		t.Error(err)
	}
	quiet := Render(c)
	router := render(c, false, unknown, answering, []maintenance.Work{{Kept: []maintenance.Target{{Neighbor: "198.51.100.7"}, {Neighbor: "fe80::5%eth0"}}}}, unknown)
	one := render(c, false, unknown, answering, []maintenance.Work{{Target: maintenance.Target{Neighbor: "192.0.2.5"}, Shutdown: true}}, unknown)
	// What is not in maintenance has the same functions with the same names, and nobody needs
	// another setting that cannot change while a session is up.
	functions := strings.SplitAfter(quiet, "\n}\n")
	for _, conf := range []string{router, one} {
		for _, f := range functions {
			if f = strings.TrimSpace(f); strings.HasPrefix(f, "function policy_") && !strings.Contains(conf, f) {
				t.Errorf("maintenance changes\n%s", f)
			}
		}
		if got, want := strings.Count(conf, "import table on;"), strings.Count(quiet, "import table on;"); got != want || want != 1 {
			t.Errorf("%d import tables, %d without maintenance", got, want)
		}
	}
	// Nor does one in maintenance notice when another one is as well.
	second := maintenance.Work{Target: maintenance.Target{Neighbor: "192.0.2.8"}}
	alone := render(c, false, unknown, answering, []maintenance.Work{second}, unknown)
	both := render(c, false, unknown, answering, []maintenance.Work{second, {Target: maintenance.Target{Neighbor: "192.0.2.2"}}}, unknown)
	if a, b := protocol(alone, "bgp_192_0_2_8"), protocol(both, "bgp_192_0_2_8"); a != b || !strings.Contains(a, "drain_AGAIN_") {
		t.Errorf("with another one in maintenance:\n%s\nalone:\n%s", b, a)
	}
	for _, tt := range []struct {
		name    string
		changes bool // what the router receives, if all of it is in maintenance
	}{
		{"bgp_192_0_2_2", true}, {"bgp_192_0_2_4", false}, {"bgp_192_0_2_5", false}, {"bgp_fe80__1_on_eth0", true}, {"vrf_red__bgp_192_0_2_2", true},
		{"bgp_range_198_51_100_0_24", false}, {"bgp_range_fe80___64", false}, // cannot send their routes again
	} {
		imports := func(conf string) string {
			_, s, ok := strings.Cut(protocol(conf, tt.name), "\t\timport ")
			if !ok {
				t.Fatalf("no import of %s in\n%s", tt.name, conf)
			}
			s, _, _ = strings.Cut(strings.ReplaceAll(s, "\t\timport ", ""), "\n\t\texport")
			return s
		}
		if changed := imports(router) != imports(quiet); changed != tt.changes {
			t.Errorf("%s: changed is %v: %s", tt.name, changed, imports(router))
		}
	}
	if !strings.Contains(protocol(one, "bgp_192_0_2_5"), "disabled;") || strings.Count(one, "disabled;") != 1 {
		t.Errorf("one neighbor is shut down:\n%s", one)
	}
	if protocol(one, "bgp_192_0_2_2") != protocol(quiet, "bgp_192_0_2_2") {
		t.Errorf("others change with a neighbor:\n%s", one)
	}
}

// TestDrainSemantics has BIRD run the policies: what maintenance does comes last, also after a
// policy that replaces all communities and one that another one applies.
func TestDrainSemantics(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("bird is not installed (make test)")
	}
	c := parse(t, serviced)
	d := bird.Daemon{Socket: filepath.Join(t.TempDir(), "none"), Config: filepath.Join(t.TempDir(), "bird.conf")}
	conf := render(c, false, unknown, answering, []maintenance.Work{{}}, unknown)
	if err := d.Check(context.Background(), conf); err != nil {
		t.Fatalf("%v\n%s", err, conf)
	}
	// What is received goes through the import of a session, and then to others.
	type step struct{ instance, neighbor, direction string }
	in, customer := step{"", "192.0.2.2", "import"}, step{"", "192.0.2.3", "export"}
	router, transit := []maintenance.Work{{}}, []maintenance.Work{{Target: maintenance.Target{Neighbor: "192.0.2.2"}}}
	for what, tt := range map[string]struct {
		work  []maintenance.Work
		steps []step
		want  string // or nothing if it is rejected
	}{
		"received":                        {router, []step{in}, "0|7:7|"},
		"received, in service":            {nil, []step{in}, "300|7:7|"},
		"advertised":                      {router, []step{{"", "192.0.2.2", "export"}}, "100|1:1 65535:0|"},
		"own policy for export":           {router, []step{customer}, "100|1:1 64500:70|65000 65000 65000"},
		"own policy for import":           {router, []step{{"red", "192.0.2.2", "import"}}, "300|7:7 64500:70|65000 65000 65000"},
		"transit for peers":               {router, []step{in, {"", "192.0.2.8", "export"}}, ""},
		"transit for peers, in service":   {nil, []step{in, {"", "192.0.2.8", "export"}}, ""},
		"only transit in maintenance":     {transit, []step{in, {"", "192.0.2.8", "export"}}, ""},
		"AS, in service":                  {nil, []step{in, {"", "192.0.2.7", "export"}}, "350|7:7|"},
		"AS, the router":                  {router, []step{in, {"", "192.0.2.7", "export"}}, "0|7:7 65535:0|"}, // static here, see below
		"AS, only transit in maintenance": {transit, []step{in, {"", "192.0.2.7", "export"}}, "0|7:7|"},
		"AS, own policy":                  {transit, []step{in, {"", "192.0.2.10", "export"}}, "0|7:7|"},
		"AS, own policy, the router":      {router, []step{in, {"", "192.0.2.10", "export"}}, "0|7:7 64500:70|65000 65000 65000"},
		"another instance":                {router, []step{in, {"red", "", "from"}}, "0|7:7|"},
		"another instance, in service":    {nil, []step{in, {"red", "", "from"}}, "350|7:7|"},
		"another instance, and the AS":    {router, []step{in, {"red", "", "from"}, {"", "192.0.2.8", "export"}}, "0|7:7 65535:0|"}, // it has 350 there
	} {
		pc := newCompiler(c)
		pc.work = tt.work
		var filters []string
		for _, x := range tt.steps {
			for _, i := range instances(c) {
				if i.Name != x.instance {
					continue
				}
				if x.direction == "from" {
					filters = append(filters, "filter { "+pc.fromTable(i.Node.Entry("import-from", "default").Strs("policy"), i.env(), pc.passOn())+"reject; }")
					continue
				}
				for _, g := range i.Node.Get("protocols", "bgp").Entries("group") {
					if n := g.Entry("neighbor", x.neighbor); n != nil {
						s := session{i, g, n}
						filters = append(filters, pc.chain(s, x.direction, "all", s.env()))
					}
				}
			}
		}
		got := ""
		for _, r := range through(t, pc.out.String(), filters, tt.want != "") {
			got = r.LocalPref + "|" + r.Communities + "|" + r.ASPath
			if len(r.Other) > 0 {
				t.Errorf("%s: shows %q", what, r.Other)
			}
		}
		if got != tt.want {
			t.Errorf("%s: got %q, want %q from %q", what, got, tt.want, filters)
		}
	}
}

// through returns what filters make of a static route, one after the other.
func through(t *testing.T, functions string, filters []string, some bool) []*bird.Route {
	t.Helper()
	number := 0
	if some {
		number = 1
	}
	conf := "router id 1.1.1.1; protocol device {} roa4 table rpki4; roa6 table rpki6;\n" + preferences + "\n" + functions + `
ipv4 table t_0; protocol static { ipv4 { table t_0; }; route 10.1.0.0/16 blackhole { bgp_community.add((7,7)); bgp_local_pref = 100; }; }
`
	for i, f := range filters {
		conf += fmt.Sprintf("ipv4 table t_%[1]d; protocol pipe { table t_%[1]d; peer table t_%[2]d; import %[3]s; export none; }\n", i+1, i, f)
	}
	return routesOf(t, conf, fmt.Sprintf("t_%d", len(filters)), number)
}

func TestMaintenanceTarget(t *testing.T) {
	c := parse(t, serviced)
	for in, want := range map[maintenance.Target]string{
		{}: "", {Neighbor: "192.0.2.2"}: "192.0.2.2", {Neighbor: "fe80::1"}: "fe80::1%eth0", {Neighbor: "fe80::1%eth0"}: "fe80::1%eth0",
		{Neighbor: "198.51.100.0/24"}: "198.51.100.0/24", {Instance: "red", Neighbor: "192.0.2.2"}: "192.0.2.2",
	} {
		if got, err := MaintenanceTarget(c, in); err != nil || got.Neighbor != want || got.Instance != in.Instance {
			t.Errorf("%+v: %+v, %v", in, got, err)
		}
	}
	for _, in := range []maintenance.Target{{Neighbor: "192.0.2.77"}, {Neighbor: "x"}, {Instance: "red"}, {Instance: "red", Neighbor: "192.0.2.3"}, {Instance: "blue", Neighbor: "192.0.2.2"}, {Neighbor: "fe80::1%eth1"}} {
		if got, err := MaintenanceTarget(c, in); err == nil {
			t.Errorf("%+v: %+v", in, got)
		}
	}
}
