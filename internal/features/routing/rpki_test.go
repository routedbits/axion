package routing

import (
	"context"
	"fmt"
	"maps"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/test/rtr"
)

// run starts a real BIRD. It leaves the kernel alone, which other tests use at
// the same time.
func run(t *testing.T, conf string) bird.Daemon {
	t.Helper()
	return runAll(t, withoutKernel(conf))
}

func runAll(t *testing.T, conf string) bird.Daemon {
	t.Helper()
	dir := t.TempDir()
	d := bird.Daemon{Socket: filepath.Join(dir, "ctl"), Config: filepath.Join(dir, "bird.conf")}
	if err := d.Check(context.Background(), conf); err != nil {
		t.Fatalf("%v\n%s", err, conf)
	}
	_ = d.Configure(context.Background(), conf) // only writes the file
	cmd := exec.Command("bird", "-f", "-c", d.Config, "-s", d.Socket, "-P", filepath.Join(dir, "pid"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return d
}

func withoutKernel(conf string) string {
	lines := slices.DeleteFunc(strings.Split(conf, "\n"), func(l string) bool { return strings.HasPrefix(l, "protocol kernel ") })
	return strings.Join(lines, "\n")
}

// TestRealCaches connects to caches that know different versions of RTR. Many
// hang up when a router begins with a newer one.
func TestRealCaches(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	conf := "routing-options { rpki {\n"
	for v := range byte(3) {
		a := rtr.Serve(t, v, []rtr.Origin{{Prefix: "192.0.2.0/24", Max: 24, AS: 65001}})
		conf += fmt.Sprintf("server v%d { address 127.0.0.1; port %d; version %d; refresh-time 100; expire-time 700; }\n", v, a.Port(), min(v, 1))
	}
	d := run(t, Render(parse(t, conf+"} }")))
	ctx := context.Background()
	var l []*bird.Connection
	for range 50 {
		l, _ = d.Connections(ctx)
		up := 0
		for _, c := range l {
			if c.Up && c.RPKI.IPv4 == 1 {
				up++
			}
		}
		if up == 3 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(l) != 3 {
		t.Fatalf("%d connections", len(l))
	}
	for _, c := range l {
		if !c.Up || c.RPKI.IPv4 != 1 {
			t.Errorf("%s: %s %+v", c.Name, c.State, c.RPKI)
		}
		// Those of the configuration count, not those of the server.
		if c.RPKI.RefreshInterval != 100 || c.RPKI.ExpireInterval != 700 {
			t.Errorf("%s: timers %+v", c.Name, c.RPKI)
		}
	}
}

// TestDisabledCache turns a server off and on again while BIRD runs.
func TestDisabledCache(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	a := rtr.Serve(t, 1, []rtr.Origin{{Prefix: "192.0.2.0/24", Max: 24, AS: 65001}})
	conf := func(more string) string {
		return Render(parse(t, fmt.Sprintf("routing-options { rpki { server a { address 127.0.0.1; port %d; %s } } }", a.Port(), more)))
	}
	ctx := context.Background()
	d := run(t, conf(""))
	entries := func(want int) {
		t.Helper()
		var got []*bird.Origin
		for range 100 {
			got, _, _ = d.Origins(ctx, bird.OriginQuery{Limit: 10})
			l, _ := d.Connections(ctx)
			if len(l) == 1 && l[0].Up == (want > 0) && len(got) == want {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("%d entries, not %d", len(got), want)
	}
	entries(1)
	if err := d.Configure(ctx, conf("disable;")); err != nil {
		t.Fatal(err)
	}
	entries(0)
	if err := d.ClearCache(ctx, "a"); err == nil {
		t.Error("says that it connects a disabled server anew")
	}
	if err := d.Configure(ctx, conf("")); err != nil {
		t.Fatal(err)
	}
	entries(1)
}

// TestOriginValidation has a neighbor announce routes with right and wrong
// origins, and looks at what a policy makes of them while the data of the RPKI
// server changes.
func TestOriginValidation(t *testing.T) {
	testutil.RequireNamespace(t) // for the BGP port
	routes := []struct {
		prefix string
		origin int
	}{
		{"192.0.2.0/24", 65001}, {"198.51.32.0/20", 65001}, {"198.51.16.0/20", 65002}, {"198.51.100.0/24", 65001}, {"100.99.0.0/16", 65001}, {"203.0.113.0/24", 65001},
		{"2001:db8:1::/48", 65001}, {"2001:db8:2::/48", 65002}, {"2001:db8:3:1::/64", 65001}, {"2001:db9::/32", 65001},
	}
	conf := "router id 2.2.2.2; protocol device {}\n"
	for _, f := range []string{"ipv4", "ipv6"} {
		conf += "protocol static { " + f + ";\n"
		for _, r := range routes {
			if strings.Contains(r.prefix, ":") == (f == "ipv6") {
				conf += fmt.Sprintf("route %s blackhole { bgp_path.prepend(%d); };\n", r.prefix, r.origin)
			}
		}
		conf += "}\n"
	}
	run(t, conf+`protocol bgp { local 127.0.0.2 port 1790 as 65010; neighbor 127.0.0.1 as 65000; multihop; passive; strict bind;
  ipv4 { import none; export all; next hop self; }; ipv6 { import none; export all; next hop address 2001:db8:ffff::1; }; }`)

	cache := rtr.Serve(t, 1, nil)
	d := run(t, Render(parse(t, fmt.Sprintf(`routing-options { router-id 1.1.1.1; autonomous-system 65000;
  rpki { server x { address 127.0.0.1; port %d; refresh-time 1; retry-time 1; } } }
routing-instances { red { import-from default { policy CHECK; } } }
policy-options { policy-statement CHECK { term nested { then { apply CHECK-RPKI; } } } policy-statement CHECK-RPKI {
  term known { from rpki [ valid invalid ]; then metric 1; }
  term rest { except { rpki [ valid invalid ]; } then metric 2; }
  term valid { from rpki valid; then { local-preference 200; accept; } }
  term unknown { from rpki unknown; then { local-preference 50; accept; } }
  term wrong { from { rpki invalid; origin-as 65002; } then { local-preference 10; accept; } }
  term invalid { from rpki invalid; then reject; }
  term never { then { local-preference 1; accept; } }
} }
protocols { bgp { group up { type external; peer-as 65010; multihop 2; local-address 127.0.0.1; connect-retry-time 1; import CHECK;
  neighbor 127.0.0.2 { port 1790; family inet; family inet6; } } } }`, cache.Port()))))

	const unknown = "50 2"
	all := map[string]string{}
	for _, r := range routes {
		all[r.prefix] = unknown
	}
	for _, step := range []struct {
		name    string
		origins []rtr.Origin
		want    map[string]string // local preference and MED of the routes that are left
	}{
		{"without data", nil, all},
		{"with data", []rtr.Origin{{Prefix: "192.0.2.0/24", Max: 24, AS: 65001}, {Prefix: "198.51.0.0/16", Max: 20, AS: 65001}, {Prefix: "100.99.0.0/16", Max: 16, AS: 0}, {Prefix: "2001:db8::/32", Max: 48, AS: 65001}},
			map[string]string{"192.0.2.0/24": "200 1", "198.51.32.0/20": "200 1", "198.51.16.0/20": "10 1", "203.0.113.0/24": unknown,
				"2001:db8:1::/48": "200 1", "2001:db8:2::/48": "10 1", "2001:db9::/32": unknown}},
		{"with other data", []rtr.Origin{{Prefix: "192.0.2.0/24", Max: 24, AS: 65099}, {Prefix: "203.0.113.0/24", Max: 24, AS: 65099}, {Prefix: "203.0.113.0/24", Max: 24, AS: 65001}, {Prefix: "2001:db9::/32", Max: 32, AS: 65099}},
			map[string]string{"198.51.32.0/20": unknown, "198.51.16.0/20": unknown, "198.51.100.0/24": unknown, "100.99.0.0/16": unknown, "203.0.113.0/24": "200 1",
				"2001:db8:1::/48": unknown, "2001:db8:2::/48": unknown, "2001:db8:3:1::/64": unknown}},
	} {
		cache.Set(step.origins)
		for _, q := range []bird.RouteQuery{{Neighbor: "127.0.0.2"}, {Instance: "red"}} {
			var got map[string]string
			for range 100 {
				l, _ := d.Routes(context.Background(), q)
				got = map[string]string{}
				for _, r := range l.Routes {
					if r.Protocol != "BGP" {
						continue // networks of this machine
					}
					got[r.Prefix] = r.LocalPref + " " + r.MED
				}
				if maps.Equal(got, step.want) {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if !maps.Equal(got, step.want) {
				t.Errorf("%s, %+v:\ngot  %v\nwant %v", step.name, q, got, step.want)
			}
		}
	}
}
