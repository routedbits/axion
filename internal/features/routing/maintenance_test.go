package routing

import (
	"context"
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
  policy-statement IN { term a { then { local-preference 300; accept; } } }
  policy-statement NESTED { term a { then { community { set ALL2; } accept; } } }
  policy-statement OUT { term a { then { apply NESTED; } } }
  community ALL2 { members 1:1; }
  policy-statement PREPEND { term a { then { as-path-prepend 3; community { add PROVIDER; } } } }
}
interfaces { eth0 { family inet6; } }
protocols { bgp {
  group up { type external; peer-as 64500; import IN; export OUT; neighbor 192.0.2.2; neighbor 192.0.2.3 { maintenance { export PREPEND; } } listen-range 198.51.100.0/24; neighbor fe80::1%eth0; }
  group none { type external; peer-as 64501; neighbor 192.0.2.4; }
  group core { type internal; neighbor 192.0.2.5; neighbor 192.0.2.6 { next-hop-self; } }
} }
routing-instances { red { protocols { bgp { maintenance { import PREPEND; } group x { type external; peer-as 64502; import IN; neighbor 192.0.2.2; } } } } }`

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
	if strings.Contains(quiet, "65535") || strings.Contains(quiet, "bgp_local_pref = 0") {
		t.Errorf("without maintenance:\n%s", quiet)
	}
	router := render(c, false, unknown, answering, []maintenance.Work{{Kept: []maintenance.Target{{Neighbor: "198.51.100.7"}}}})
	one := render(c, false, unknown, answering, []maintenance.Work{{Target: maintenance.Target{Neighbor: "192.0.2.5"}, Shutdown: true}})
	const in, out = "bgp_local_pref = 0;", "bgp_community.add((65535,0));"
	for _, tt := range []struct {
		conf, name string
		want       string // a part of the protocol, or nothing if it stays as it is
	}{
		{router, "bgp_192_0_2_2", ""}, // in functions, see below
		{router, "bgp_192_0_2_4", "import none;\n\t\texport none;"},
		{router, "bgp_192_0_2_5", "import all;\n\t\texport filter { if source != RTS_BGP then reject; if source != RTS_BGP then { " + out + " " + in + " } accept; };"},
		{router, "bgp_192_0_2_6", "export filter { if source != RTS_BGP then reject; " + out + " " + in + " accept; };"},
		{one, "bgp_192_0_2_5", "import filter { " + in + " accept; };\n\t\texport filter { if source != RTS_BGP then reject; " + out + " " + in + " accept; };"},
		{one, "bgp_192_0_2_5", "disabled;"},
	} {
		if got := protocol(tt.conf, tt.name); got == "" || !strings.Contains(got, tt.want) {
			t.Errorf("%s: missing %q in\n%s", tt.name, tt.want, got)
		}
	}
	if strings.Count(one, "disabled;") != 1 || protocol(one, "bgp_192_0_2_6") != protocol(quiet, "bgp_192_0_2_6") {
		t.Errorf("others change with a neighbor:\n%s", one)
	}
	importOf := func(conf, name string) string {
		_, s, _ := strings.Cut(protocol(conf, name), "import ")
		s, _, _ = strings.Cut(s, "\n")
		return s
	}
	if importOf(router, "bgp_range_198_51_100_0_24") == importOf(router, "bgp_192_0_2_2") {
		t.Errorf("a neighbor that cannot send its routes again gets another import:\n%s", router)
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
	conf := render(c, false, unknown, answering, []maintenance.Work{{}})
	if err := d.Check(context.Background(), conf); err != nil {
		t.Fatalf("%v\n%s", err, conf)
	}
	pc := newCompiler(c)
	pc.work = []maintenance.Work{{}}
	filters := map[string]string{}
	for _, i := range instances(c) {
		for _, g := range i.Node.Get("protocols", "bgp").Entries("group") {
			for _, n := range members(g) {
				s := session{i, g, n}
				for _, dir := range []string{"import", "export"} {
					filters[i.Name+" "+n.Key+" "+dir] = pc.chain(s, dir, "all", s.env())
				}
			}
		}
	}
	for name, want := range map[string]string{
		" 192.0.2.2 import":    "0|7:7|",
		" 192.0.2.2 export":    "|1:1 65535:0|",
		" 192.0.2.3 export":    "|1:1 64500:70|65000 65000 65000",
		"red 192.0.2.2 import": "300|7:7 64500:70|65000 65000 65000",
	} {
		r := through(t, pc.out.String(), filters[name])
		if got := r.LocalPref + "|" + r.Communities + "|" + r.ASPath; got != want {
			t.Errorf("%s: got %q, want %q from %s", name, got, want, filters[name])
		}
	}
}

// through returns what a filter makes of a route.
func through(t *testing.T, functions, filter string) *bird.Route {
	t.Helper()
	r := routesOf(t, `router id 1.1.1.1; protocol device {} ipv4 table t_src; ipv4 table t_dst;
protocol static { ipv4 { table t_src; }; route 10.1.0.0/16 blackhole { bgp_community.add((7,7)); }; }
`+functions+`
protocol pipe { table t_dst; peer table t_src; import `+filter+`; export none; }
`, "t_dst", 1)
	if len(r) != 1 {
		t.Fatalf("routes: %+v", r)
	}
	return r[0]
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
	for _, in := range []maintenance.Target{{Neighbor: "192.0.2.9"}, {Neighbor: "x"}, {Instance: "red"}, {Instance: "red", Neighbor: "192.0.2.3"}, {Instance: "blue", Neighbor: "192.0.2.2"}, {Neighbor: "fe80::1%eth1"}} {
		if got, err := MaintenanceTarget(c, in); err == nil {
			t.Errorf("%+v: %+v", in, got)
		}
	}
}
