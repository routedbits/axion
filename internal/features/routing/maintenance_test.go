package routing

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/relay"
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
	one := render(c, false, unknown, answering, []maintenance.Work{{Target: maintenance.Target{Neighbor: "192.0.2.5"}, CloseSessions: true}}, unknown)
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
	// At the end, a neighbor first sends its routes again, before others hear of it.
	ending := second
	ending.Ending = true
	last := protocol(render(c, false, unknown, answering, []maintenance.Work{ending}, unknown), "bgp_192_0_2_8")
	if got, want := MaintenanceImports(c), []maintenance.Target{{Neighbor: "192.0.2.9"}, {Instance: "red", Neighbor: "192.0.2.2"}}; !slices.Equal(got, want) {
		t.Errorf("own policies: %v", got)
	}
	split := func(s string) (imports, exports string) {
		imports, exports, _ = strings.Cut(s, "\n\t\texport ")
		return imports, exports
	}
	in, out := split(last)
	usual, _ := split(protocol(quiet, "bgp_192_0_2_8"))
	if _, drained := split(protocol(alone, "bgp_192_0_2_8")); in != usual || out != drained || !strings.Contains(out, "drain_") {
		t.Errorf("at the end of maintenance:\n%s", last)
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
		t.Errorf("the session of one neighbor is closed:\n%s", one)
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

const connected = `policy-options { policy-statement ALL { term a { then accept; } } }
routing-options { router-id 192.0.2.1; autonomous-system 65000;
  static {
    203.0.113.0/24 { next-hop 192.0.2.2; backup 1 { next-hop 198.51.100.2; } }
  }
}
interfaces {
  eth0 { family inet { address 192.0.2.1/24; } family inet6 { address 2001:db8::1/64; } unit 5 { vlan-id 5; family inet { address 10.5.0.1/24; } } }
  eth1 { family inet { address 198.51.100.1/24; address 192.0.2.129/25; } family inet6 { address 2001:db8:1::1/64; } }
  eth2 { family inet { address 192.0.2.1/24; } family inet6; }
  gre1 { family inet { address 10.9.0.1/30; } tunnel { local-address 192.0.2.1; remote-address 192.0.2.9; } }
}
protocols { bgp {
  group up { type external; peer-as 64500; import ALL; export ALL; neighbor 192.0.2.2; neighbor 192.0.2.130; neighbor 10.5.0.2; neighbor 10.9.0.2; neighbor 2001:db8::2; neighbor fe80::1%eth0; neighbor fe80::1%eth1; neighbor 100.64.0.9;
    listen-range 192.0.2.32/27; listen-range 192.0.0.0/16; listen-range fe80::/64; }
  group far { type external; peer-as 64501; multihop 5; neighbor 203.0.113.9; }
  group core { type internal; neighbor 10.0.0.1; neighbor 192.0.2.3; }
} }
routing-instances { red { interface eth2; protocols { bgp { group up { type external; peer-as 64500; neighbor 192.0.2.2; neighbor fe80::2%eth2; } } } } }`

// TestOverInterface: which sessions belong to an interface, and that only these change.
func TestOverInterface(t *testing.T) {
	c := parse(t, connected)
	for _, err := range (Feature{}).Validate(c) {
		t.Error(err)
	}
	learned := []maintenance.Network{{Interface: "eth0", Prefix: netip.MustParsePrefix("100.64.0.1/24")}}
	quiet := Render(c)
	for name, want := range map[string]string{
		"eth0":   "192.0.2.2 10.5.0.2 10.9.0.2 2001:db8::2 fe80::1%eth0 100.64.0.9 192.0.2.32/27 192.0.2.3",
		"eth0.5": "10.5.0.2", "gre1": "10.9.0.2", "eth1": "192.0.2.130 fe80::1%eth1", "eth2": "red/192.0.2.2 red/fe80::2%eth2",
	} {
		w := maintenance.Work{Target: maintenance.Target{Interface: name}, CloseSessions: true}
		if name == "eth0" {
			w.Learned = learned
		}
		var got []string
		for _, n := range MaintenanceScope(c, w).Neighbors {
			got = append(got, strings.TrimPrefix(n.Instance+"/"+n.Neighbor, "/"))
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("%s: %s, want %s", name, s, want)
		}
		if conf := render(c, false, unknown, answering, []maintenance.Work{w}, unknown); strings.Count(conf, "disabled;") != len(got) {
			t.Errorf("%s: %d sessions are closed, want %d", name, strings.Count(conf, "disabled;"), len(got))
		}
	}
	// Otherwise the same as maintenance of the neighbor.
	one := func(t maintenance.Target) string {
		return protocol(render(c, false, unknown, answering, []maintenance.Work{{Target: t}}, unknown), "bgp_10_5_0_2")
	}
	a, b := one(maintenance.Target{Interface: "eth0.5"}), one(maintenance.Target{Neighbor: "10.5.0.2"})
	if a != b || a == protocol(quiet, "bgp_10_5_0_2") {
		t.Errorf("with the interface:\n%s\nalone:\n%s", a, b)
	}
}

// TestOverlappingNetworks: interfaces that are switched off count for nothing, and if several have
// an address in their networks, the traffic may use any of the smallest.
func TestOverlappingNetworks(t *testing.T) {
	c := parse(t, `policy-options { policy-statement ALL { term a { then { accept; } } } }
routing-options { router-id 192.0.2.1; autonomous-system 65000; static { 203.0.113.0/24 { next-hop 192.0.2.2; } } }
interfaces {
  eth0 { disable; family inet { address 192.0.2.1/24; } unit 5 { vlan-id 5; family inet { address 198.51.100.1/24; } } }
  eth1 { family inet { address 192.0.2.3/24; } }
  eth2 { family inet { address 198.51.100.3/24; } unit 7 { vlan-id 7; disable; family inet { address 192.0.2.5/25; } } }
  eth3 { family inet { address 10.0.0.1/24; } }
  eth4 { family inet { address 10.0.0.3/24; } }
  eth5 { family inet { address 10.1.0.1/16; } }
  eth6 { family inet { address 10.1.2.129/25; } }
}
protocols { bgp { group up { type external; peer-as 64500; import ALL; export ALL;
  neighbor 192.0.2.2; neighbor 198.51.100.2; neighbor 10.0.0.2; listen-range 10.1.2.0/24; listen-range 10.1.3.0/24; } } }`)
	for name, want := range map[string]string{
		"eth0": "", "eth1": "192.0.2.2", "eth0.5": "", "eth2": "198.51.100.2", "eth2.7": "", "eth3": "10.0.0.2", "eth4": "10.0.0.2", "eth5": "10.1.3.0/24", "eth6": "",
	} {
		w := maintenance.Work{Target: maintenance.Target{Interface: name}}
		var got []string
		for _, n := range MaintenanceScope(c, w).Neighbors {
			got = append(got, n.Neighbor)
		}
		if s := strings.Join(got, " "); s != want {
			t.Errorf("%s: %q, want %q", name, s, want)
		}
		drained := strings.Contains(render(c, false, unknown, answering, []maintenance.Work{w}, unknown), "via 192.0.2.2 { preference")
		if drained != (name == "eth1") {
			t.Errorf("%s: the static route is drained: %v", name, drained)
		}
	}
}

type acceptsAll struct{}

func (acceptsAll) Check(context.Context, string) error     { return nil }
func (acceptsAll) Configure(context.Context, string) error { return nil }

// TestDrainedByInterfaces: what is applied is remembered for the metrics, with the gateways.
func TestDrainedByInterfaces(t *testing.T) {
	c := parse(t, strings.Replace(connected, "next-hop 192.0.2.2;", "next-hop 192.0.2.2; check { enable; }", 1))
	var got maintenance.Scope
	f := Feature{Daemon: acceptsAll{}, SetStations: func([]relay.Target) {}, Drained: func(s maintenance.Scope) { got = s },
		Maintenance: func() []maintenance.Work {
			return []maintenance.Work{{Target: maintenance.Target{Neighbor: "192.0.2.3"}}, {Target: maintenance.Target{Interface: "eth0"}}, {Target: maintenance.Target{Interface: "eth1"}}}
		}}
	if err := f.Apply(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if len(got.Interfaces) != 4 || len(got.Neighbors) != 9 || len(got.Gateways) != 1 || got.Gateways[0].Address.String() != "192.0.2.2" {
		t.Errorf("%+v", got)
	}
}

func TestInterfaceTarget(t *testing.T) {
	c := parse(t, `interfaces { eth0 { unit 5 { vlan-id 5; } } eth1; bond0 { bond { member eth2; } } bridge0 { bridge { member eth3; } }
  eth4 { unit 5 { vlan-id 5; } family inet { address 192.0.2.1/24; } } vxlan1 { vxlan { vni 1; local-address 192.0.2.1; remote-address 192.0.2.2; } } bridge1 { bridge { member eth4.5; member vxlan1; } }
  eth5 { unit 5 { vlan-id 5; } unit 6 { vlan-id 6; } } eth6 { disable; } bridge2 { bridge { member eth5.5; member eth6; } } bridge3 { bridge { member eth5.6; member eth7; } } } routing-instances { red { interface eth1; } }`)
	for in, want := range map[maintenance.Target]string{
		{Interface: "eth0"}: "", {Interface: "eth0.5"}: "", {Interface: "bond0"}: "", {Interface: "eth1"}: "", {Interface: "eth1", Instance: "red"}: "",
		{Interface: "eth0", Instance: "red"}: `not in the routing instance "red"`, {Interface: "eth9"}: `"eth9" is not configured`, {Interface: "eth0.6"}: "not configured", {Interface: "x"}: "not configured",
		{Interface: "eth4"}: "", {Interface: "eth5"}: "bridge3 has members that are not on eth5", {Interface: "bridge3"}: "",
		{Interface: "eth2"}: "eth2 is a member of bond0", {Interface: "eth3"}: "eth3 is a member of bridge0", {Interface: "eth0", Neighbor: "192.0.2.1"}: "not both",
	} {
		got, err := MaintenanceTarget(c, in)
		if want == "" && (err != nil || got != maintenance.Target{Interface: in.Interface}) || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%+v: %+v, %v", in, got, err)
		}
	}
}
