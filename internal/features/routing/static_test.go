package routing

import (
	"context"
	"fmt"
	"log/slog"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/gateway"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/probe"
	"github.com/routedbits/axion/internal/relay"
	"github.com/routedbits/axion/internal/testutil"
)

// TestBackupRoutes unplugs one cable after the other.
func TestBackupRoutes(t *testing.T) {
	ip := cables(t)
	d := run(t, Render(parse(t, `routing-options { static {
  0.0.0.0/0 { next-hop 10.77.1.2; backup 1 { next-hop 10.77.2.2; } backup 2 { discard; } }
  ::/0 { next-hop fe80::1; interface eth90; backup 1 { interface eth91; } backup 4 { reject; } }
  203.0.113.0/24 { backup 3 { next-hop 10.77.2.2; } }
} }`)))
	active(t, d, "unicast 10.77.1.2 on eth90", "unicast fe80::1 on eth90")
	ip("link set eth90far down")
	active(t, d, "unicast 10.77.2.2 on eth91", "unicast dev eth91")
	ip("link set eth91far down")
	active(t, d, "discard", "unreachable")
	ip("link set eth91far up")
	active(t, d, "unicast 10.77.2.2 on eth91", "unicast dev eth91")
	ip("link set eth90far up")
	active(t, d, "unicast 10.77.1.2 on eth90", "unicast fe80::1 on eth90")
}

// TestLinksAfterCommit: routes follow the links also after another commit, whether it changes
// them or not.
func TestLinksAfterCommit(t *testing.T) {
	ip := cables(t)
	const routes = `routing-options { static {
  0.0.0.0/0 { next-hop 10.77.1.2; backup 1 { next-hop 10.77.2.2; } }
  ::/0 { next-hop 2001:db8:77:1::2; backup 1 { interface eth91; } }
  %s
} }`
	d := run(t, Render(parse(t, fmt.Sprintf(routes, ""))))
	const first4, second4 = "unicast 10.77.1.2 on eth90", "unicast 10.77.2.2 on eth91"
	const first6, second6 = "unicast 2001:db8:77:1::2 on eth90", "unicast dev eth91"
	active(t, d, first4, first6)
	for _, more := range []string{"", "203.0.113.0/24 { next-hop 10.77.1.2; } 192.0.2.0/24 { next-hop 10.77.2.2; }", "192.0.2.0/24 { next-hop 10.77.2.2; }"} {
		if err := (onlyBIRD{d}).Configure(t.Context(), Render(parse(t, fmt.Sprintf(routes, more)))); err != nil {
			t.Fatal(err)
		}
		ip("link set eth90far down")
		active(t, d, second4, second6)
		ip("link set eth90far up")
		active(t, d, first4, first6)
	}
}

// cables makes eth90 and eth91, whose far ends are eth90far and eth91far. It
// returns a function that runs ip.
func cables(t *testing.T) func(args string) {
	t.Helper()
	testutil.RequireNamespace(t)
	ip := func(args string) {
		t.Helper()
		if out, err := exec.Command("ip", strings.Fields(args)...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %s", args, out)
		}
	}
	for _, l := range []struct{ name, net string }{{"eth90", "1"}, {"eth91", "2"}} {
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: l.name}, PeerName: l.name + "far"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = netif.Kernel{}.Delete(l.name) })
		ip("addr add 10.77." + l.net + ".1/24 dev " + l.name)
		ip("addr add 2001:db8:77:" + l.net + "::1/64 dev " + l.name)
		ip("link set " + l.name + " up")
		ip("link set " + l.name + "far up")
	}
	return ip
}

// active waits until these are the default routes in use.
func active(t *testing.T, d bird.Daemon, want4, want6 string) {
	t.Helper()
	var got [2]string
	for range 150 {
		for i, p := range []string{"0.0.0.0/0", "::/0"} {
			l, _ := d.Routes(context.Background(), bird.RouteQuery{For: p, Limit: 10}) // BIRD may be starting
			got[i] = ""
			for _, r := range l.Routes {
				if r.Active {
					got[i] = strings.TrimSpace(r.Type + " " + strings.Join(r.NextHops, " "))
				}
			}
		}
		if got == [2]string{want4, want6} {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("got %q, want %q and %q", got, want4, want6)
}

// TestCheckedGateways has gateways that stop answering while their links stay
// up.
func TestCheckedGateways(t *testing.T) {
	cables(t)
	var silent sync.Map // addresses that do not answer
	gateways := gateway.New(slog.New(slog.DiscardHandler))
	gateways.Probe = func(ctx context.Context, o probe.Options, emit func(probe.Result) error) error {
		for ctx.Err() == nil {
			kind := probe.Reply
			if _, no := silent.Load(o.Target.String()); no {
				kind = probe.Timeout
			}
			_ = emit(probe.Result{Kind: kind})
			time.Sleep(20 * time.Millisecond)
		}
		return nil
	}
	c := parse(t, `routing-options { static {
  0.0.0.0/0 { next-hop 10.77.1.2; check { enable; } backup 1 { next-hop 10.77.2.2; check { enable; } } }
  ::/0 { next-hop [ 2001:db8:77:1::2 2001:db8:77:2::2 ]; check { enable; } backup 1 { interface eth91; } }
} }`)
	d := run(t, Render(c))
	const first4, second4 = "unicast 10.77.1.2 on eth90", "unicast 10.77.2.2 on eth91"
	const first6, second6, backup6 = "unicast 2001:db8:77:1::2 on eth90", "unicast 2001:db8:77:2::2 on eth91", "unicast dev eth91"
	both6 := first6 + " weight 1 2001:db8:77:2::2 on eth91 weight 1"
	active(t, d, first4, both6)
	f := Feature{Daemon: onlyBIRD{d}, SetStations: func([]relay.Target) {}, Gateways: gateways}
	gateways.Changed = func(ctx context.Context) error { return f.Apply(ctx, c) }
	if err := f.Apply(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	go gateways.Run(t.Context())

	silent.Store("10.77.1.2", true)
	silent.Store("2001:db8:77:1::2", true)
	active(t, d, second4, second6) // the other of two next hops goes on
	silent.Store("10.77.2.2", true)
	silent.Store("2001:db8:77:2::2", true)
	active(t, d, first4, backup6) // nobody answers: the first one is as good as any
	silent.Delete("10.77.2.2")
	active(t, d, second4, backup6)
	silent.Clear()
	active(t, d, first4, both6)
}

// onlyBIRD leaves out the kernel, like run.
type onlyBIRD struct{ bird.Daemon }

func (o onlyBIRD) Configure(ctx context.Context, conf string) error {
	return o.Daemon.Configure(ctx, withoutKernel(conf))
}

// TestStaticMaintenance: a route over an interface in maintenance leaves the traffic to any other
// that works, and is used if there is none.
func TestStaticMaintenance(t *testing.T) {
	cables(t)
	const first, second = "unicast 10.77.1.2 on eth90", "unicast 10.77.2.2 on eth91"
	const first6, second6 = "unicast fe80::1 on eth90", "unicast dev eth91"
	c := parse(t, `interfaces { eth90 { family inet { address 10.77.1.1/24; } } eth91 { family inet { address 10.77.2.1/24; } } }
routing-options { static {
  0.0.0.0/0 { next-hop 10.77.1.2; check { enable; } backup 1 { next-hop 10.77.2.2; check { enable; } } backup 2 { discard; } }
  ::/0 { next-hop fe80::1; interface eth90; backup 1 { interface eth91; } backup 2 { reject; } }
} }`)
	d := run(t, Render(c))
	active(t, d, first, first6)
	eth90, eth91 := maintenance.Work{Target: maintenance.Target{Interface: "eth90"}}, maintenance.Work{Target: maintenance.Target{Interface: "eth91"}}
	silent := func(address string) func(gateway.Check) bool {
		return func(c gateway.Check) bool { return c.Address.String() == address }
	}
	for _, x := range []struct {
		name         string
		work         []maintenance.Work
		down         func(gateway.Check) bool
		want4, want6 string
	}{
		{"the first", []maintenance.Work{eth90}, answering, second, second6},
		{"the second", []maintenance.Work{eth91}, answering, first, first6},
		{"both: rather a detour than a hole", []maintenance.Work{eth90, eth91}, answering, first, first6},
		{"the first, and the second is dead", []maintenance.Work{eth90}, silent("10.77.2.2"), first, second6},
		{"the second, and the first is dead", []maintenance.Work{eth91}, silent("10.77.1.2"), second, first6},
		{"in service again", nil, answering, first, first6},
	} {
		if err := (onlyBIRD{d}).Configure(t.Context(), render(c, false, unknown, x.down, x.work, unknown)); err != nil {
			t.Fatal(err)
		}
		t.Log(x.name)
		active(t, d, x.want4, x.want6)
	}
}

// TestSharedMaintenance: of several next hops, those in maintenance are only used if the others fail.
func TestSharedMaintenance(t *testing.T) {
	c := parse(t, `interfaces { eth0 { family inet { address 10.1.0.1/24; } } eth1 { family inet { address 10.2.0.1/24; } } }
routing-options { static { 0.0.0.0/0 { next-hop [ 10.2.0.3 10.1.0.2 10.2.0.2 ]; } } }`)
	conf := render(c, false, unknown, answering, []maintenance.Work{{Target: maintenance.Target{Interface: "eth0"}}}, unknown)
	if !strings.Contains(conf, "route 0.0.0.0/0 via 10.2.0.2 via 10.2.0.3;\n\troute 0.0.0.0/0 via 10.1.0.2 { preference = 5; axion_drained = 1; };") {
		t.Error(conf)
	}
}

// farEnd has a session with a router, which waits for it, and advertises some prefixes there. No
// other package may have the same ports: tests of several packages run at the same time, and BIRD
// gives a session up for good if its port is taken.
func farEnd(name, near, far string, port, as int, nextHop string, prefixes ...string) string {
	routes := ""
	for _, p := range prefixes {
		routes += " route " + p + " blackhole;"
	}
	return fmt.Sprintf(`router id %[2]s; protocol device {} protocol static { ipv4; %[6]s }
protocol bgp %[1]s { local %[3]s port %[4]d as %[5]d; neighbor %[2]s as 65000; multihop; connect delay time 1; connect retry time 1; error wait time 1, 1;
  ipv4 { import all; export filter { bgp_next_hop = %[7]s; bgp_local_pref = 100; accept; }; }; }`, name, near, far, port, as, routes, nextHop)
}

// route returns the next hops of the route in use and its local preference, or nothing.
func route(t *testing.T, d bird.Daemon, prefix string) (hops, localPref string) {
	t.Helper()
	l, _ := d.Routes(t.Context(), bird.RouteQuery{For: prefix, Limit: 10}) // BIRD may be starting
	for _, r := range l.Routes {
		if r.Active && r.Prefix == prefix {
			return strings.TrimSpace(r.Type + " " + strings.Join(r.NextHops, " ")), r.LocalPref
		}
	}
	return "", ""
}

// eventually waits until something is as wanted.
func eventually(t *testing.T, what, want string, got func() string) {
	t.Helper()
	last := ""
	for range 200 {
		if last = got(); last == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s: got %q, want %q", what, last, want)
}

// TestBackupOfBGP: a backup waits while a session is drained, and takes over once it is closed. A
// route that is drained goes on working also if another router has one that leads nowhere.
func TestBackupOfBGP(t *testing.T) {
	cables(t)
	const provider, backup, both, alone = "unicast 10.77.1.2 on eth90", "unicast 10.77.2.2 on eth91", "0.0.0.0/0", "203.0.113.0/24"
	c := parse(t, `policy-options { policy-statement ALL { term a { then { accept; } } } }
routing-options { router-id 192.0.2.1; autonomous-system 65000; static { 0.0.0.0/0 { backup 4 { next-hop 10.77.2.2; } } } }
protocols { bgp {
  group up { type external; peer-as 64500; multihop 2; local-address 127.0.0.1; import ALL; neighbor 127.0.0.2 { port 17931; passive; } }
  group core { type internal; local-address 127.0.0.1; neighbor 127.0.0.3 { port 17932; passive; } }
} }`)
	d := run(t, Render(c))
	run(t, farEnd("up", "127.0.0.1", "127.0.0.2", 17931, 64500, "10.77.1.2", both, alone))
	run(t, farEnd("core", "127.0.0.1", "127.0.0.3", 17932, 65000, "198.51.100.77", alone)) // nobody knows the way there
	settle := func(what, want string) {
		t.Helper()
		eventually(t, what, want, func() string {
			a, _ := route(t, d, both)
			b, _ := route(t, d, alone)
			return a + ", " + b
		})
	}
	settle("in service", provider+", "+provider)
	up := maintenance.Target{Neighbor: "127.0.0.2"}
	for _, x := range []struct {
		name, pref string
		work       []maintenance.Work
		want       string
	}{
		{"the neighbor", "0", []maintenance.Work{{Target: up}}, provider + ", " + provider},
		{"the router", "0", []maintenance.Work{{}}, provider + ", " + provider},
		{"closed", "", []maintenance.Work{{Target: up, CloseSessions: true}}, backup + ", " + backup},
	} {
		if err := (onlyBIRD{d}).Configure(t.Context(), render(c, false, unknown, answering, x.work, unknown)); err != nil {
			t.Fatal(err)
		}
		if x.pref != "" {
			eventually(t, x.name, x.pref, func() string { _, p := route(t, d, both); return p })
		}
		settle(x.name, x.want)
	}
}

// TestDrainedStaticInTheAS: other routers of the AS hear that a static route is drained.
func TestDrainedStaticInTheAS(t *testing.T) {
	cables(t)
	c := parse(t, `policy-options { policy-statement ALL { term a { then { accept; } } } }
interfaces { eth90 { family inet { address 10.77.1.1/24; } } }
routing-options { router-id 192.0.2.1; autonomous-system 65000; static { 203.0.113.0/24 { next-hop 10.77.1.2; } } }
protocols { bgp { group core { type internal; local-address 127.0.0.1; export ALL; neighbor 127.0.0.3 { port 17932; passive; } } } }`)
	d := run(t, Render(c))
	other := run(t, farEnd("core", "127.0.0.1", "127.0.0.3", 17932, 65000, "10.77.1.2"))
	for _, x := range []struct {
		name, want string
		work       []maintenance.Work
	}{{"in service", "100", nil}, {"drained", "0", []maintenance.Work{{Target: maintenance.Target{Interface: "eth90"}}}}, {"again", "100", nil}} {
		if err := (onlyBIRD{d}).Configure(t.Context(), render(c, false, unknown, answering, x.work, unknown)); err != nil {
			t.Fatal(err)
		}
		eventually(t, x.name, x.want, func() string {
			l, _ := other.Routes(t.Context(), bird.RouteQuery{For: "203.0.113.0/24", Limit: 10})
			for _, r := range l.Routes {
				return r.LocalPref
			}
			return ""
		})
	}
}

// TestLearnedMaintenance: a route from DHCP over an interface in maintenance leaves the traffic to
// a backup that works, but not to a hole.
func TestLearnedMaintenance(t *testing.T) {
	ip := cables(t)
	ip("route add 203.0.113.0/24 via 10.77.1.2 proto 16 metric 1000")
	c := parse(t, `interfaces { eth90 { family inet { dhcp; } } eth91 { family inet { address 10.77.2.1/24; } } }
routing-options { static { 203.0.113.0/24 { backup 1 { next-hop 10.77.2.2; check { enable; } } backup 2 { discard; } } } }`)
	// BIRD reads the kernel here, and changes nothing there.
	conf := func(work []maintenance.Work, down func(gateway.Check) bool) string {
		return regexp.MustCompile(`(?m)^(protocol kernel .*)export filter .*$`).ReplaceAllString(render(c, false, unknown, down, work, unknown), "${1}export none; }; }")
	}
	silent := func(gateway.Check) bool { return true }
	const lease, backup = "unicast 10.77.1.2 on eth90", "unicast 10.77.2.2 on eth91"
	eth90, eth91 := []maintenance.Work{{Target: maintenance.Target{Interface: "eth90"}}}, []maintenance.Work{{Target: maintenance.Target{Interface: "eth91"}}}
	d := runAll(t, conf(nil, answering))
	now := func() string { r, _ := route(t, d, "203.0.113.0/24"); return r }
	eventually(t, "BIRD has started", lease, now)
	for _, x := range []struct {
		name, want string
		work       []maintenance.Work
		down       func(gateway.Check) bool
	}{
		{"in service", lease, nil, answering}, {"its interface", backup, eth90, answering}, {"its interface, and the backup is dead", lease, eth90, silent},
		{"the other one", lease, eth91, answering}, {"in service again", lease, nil, answering},
	} {
		if err := d.Configure(t.Context(), conf(x.work, x.down)); err != nil {
			t.Fatal(err)
		}
		eventually(t, x.name, x.want, now)
	}
}

// TestSeveralNextHops: their order in the configuration does not matter.
func TestSeveralNextHops(t *testing.T) {
	ip := cables(t)
	ip("addr add 10.77.10.1/24 dev eth91")
	d := run(t, Render(parse(t, `routing-options { static {
  0.0.0.0/0 { next-hop [ 10.77.10.2 10.77.2.2 10.77.1.2 ]; }
  ::/0 { next-hop [ fe80::a:0 fe80::b ]; interface eth90; }
} }`)))
	active(t, d, "unicast 10.77.1.2 on eth90 weight 1 10.77.2.2 on eth91 weight 1 10.77.10.2 on eth91 weight 1",
		"unicast fe80::b on eth90 weight 1 fe80::a:0 on eth90 weight 1")
}

// TestPolicyChangedAfterStart: a new policy for the routes of the kernel counts, also if it
// comes before BIRD has looked at the kernel for the first time.
func TestPolicyChangedAfterStart(t *testing.T) {
	testutil.RequireNamespace(t)
	conf := func(installed string) string {
		return Render(parse(t, `policy-options { policy-statement FIB {
  term some { from { route-filter `+installed+`; } then accept; }
  term rest { then reject; }
} }
routing-options { forwarding-table { export FIB; }
  static { 198.18.1.0/24 { discard; } 198.18.2.0/24 { discard; } 2001:db8:1::/48 { discard; } 2001:db8:2::/48 { discard; } } }`))
	}
	d := runAll(t, conf("198.18.1.0/24; route-filter 2001:db8:1::/48"))
	d.StartTimeout = 10 * time.Second
	configure := func(c string) {
		t.Helper()
		if err := d.Configure(t.Context(), c); err != nil {
			t.Fatal(err)
		}
	}
	installed := func() string {
		l, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, &netlink.Route{Protocol: unix.RTPROT_BIRD}, netlink.RT_FILTER_PROTOCOL)
		if err != nil {
			return err.Error()
		}
		var out []string
		for _, r := range l {
			out = append(out, r.Dst.String())
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	eventually(t, "answer", "", func() string {
		if _, err := d.Summary(t.Context()); err != nil {
			return err.Error()
		}
		return ""
	})
	configure(conf("198.18.2.0/24; route-filter 2001:db8:2::/48"))
	eventually(t, "routes in the kernel", "198.18.2.0/24 2001:db8:2::/48", installed)
	configure(Render(parse(t, "")))
	eventually(t, "routes in the kernel", "", installed)
}
