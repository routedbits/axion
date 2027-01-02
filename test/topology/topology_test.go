//go:build topology

package topology

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// TestFailover: the preferred one of two paths dies silently. BFD notices, and
// traffic takes the other long before the hold time of BGP is over.
//
//	   b
//	  / \
//	a     d
//	  \ /
//	   c
func TestFailover(t *testing.T) {
	// The number of a router is in its AS and its addresses, that of a link is
	// made of both ends.
	session := func(own, peer, link, pref int) string {
		return fmt.Sprintf(`group to%[2]d { type external; peer-as 6500%[2]d; bfd; import IN(pref=%[4]d); export ALL;
  neighbor 10.91.%[3]d.%[2]d; neighbor 2001:db8:%[3]d::%[2]d; }
`, own, peer, link, pref)
	}
	conf := func(own, link1, link2 int, sessions ...string) string {
		return fmt.Sprintf(`system { host-name r%[1]d; }
interfaces {
  dum0 { family inet { address 10.92.%[1]d.1/32; } family inet6 { address 2001:db8:920%[1]d::1/128; } }
  eth1 { family inet { address 10.91.%[2]d.%[1]d/24; } family inet6 { address 2001:db8:%[2]d::%[1]d/64; } }
  eth2 { family inet { address 10.91.%[3]d.%[1]d/24; } family inet6 { address 2001:db8:%[3]d::%[1]d/64; } }
}
routing-options { router-id 10.92.%[1]d.1; autonomous-system 6500%[1]d;
  static { 10.92.%[1]d.0/24 { discard; } 2001:db8:920%[1]d::/48 { discard; } } }
policy-options {
  policy-statement IN { parameter pref { default 100; } term all { then { local-preference $pref; accept; } } }
  policy-statement ALL { term all { from protocol [ static bgp ]; then accept; } }
}
protocols { bgp { %[4]s } }
`, own, link1, link2, strings.Join(sessions, ""))
	}
	n := start(t, map[string]string{
		"a": conf(1, 12, 13, session(1, 2, 12, 200), session(1, 3, 13, 100)),
		"b": conf(2, 12, 24, session(2, 1, 12, 100), session(2, 4, 24, 100)),
		"c": conf(3, 13, 34, session(3, 1, 13, 100), session(3, 4, 34, 100)),
		"d": conf(4, 24, 34, session(4, 2, 24, 200), session(4, 3, 34, 100)),
	}, link{"a:eth1", "b:eth1"}, link{"a:eth2", "c:eth1"}, link{"b:eth2", "d:eth1"}, link{"c:eth2", "d:eth2"})

	preferred := func() {
		t.Helper()
		n.established("a", 4)
		n.established("d", 4)
		n.shows("a", "show route 10.92.4.1 detail", "10.91.12.2 on eth1")
		n.shows("a", "show route 2001:db8:9204::1 detail", "2001:db8:12::2 on eth1")
		n.shows("d", "show route 10.92.1.1 detail", "10.91.24.2 on eth1")
		n.shows("d", "show route 2001:db8:9201::1 detail", "2001:db8:24::2 on eth1")
	}
	traffic := func() time.Duration {
		t.Helper()
		return n.reaches("a", "10.92.1.1", "10.92.4.1") + n.reaches("a", "2001:db8:9201::1", "2001:db8:9204::1")
	}
	preferred()
	traffic()

	n.silence("b")
	// Without BFD it is 90 seconds. With it, it is one, but machines for tests
	// are busy.
	if d := traffic(); d > 15*time.Second {
		t.Errorf("traffic was interrupted for %v", d)
	} else {
		t.Logf("traffic was interrupted for %v", d.Round(100*time.Millisecond))
	}
	n.shows("a", "show route 10.92.4.1 detail", "10.91.13.3 on eth2")
	n.shows("a", "show route 2001:db8:9204::1 detail", "2001:db8:13::3 on eth2")

	n.revive("b")
	preferred()
	traffic()
}

// TestTwoProviders runs the example for containerlab: r1 is a customer of r2 and
// r3, and must not carry traffic between them, even if they have no other way.
func TestTwoProviders(t *testing.T) {
	routers := map[string]string{}
	for _, r := range []string{"r1", "r2", "r3"} {
		b, err := os.ReadFile("../../examples/containerlab/" + r + ".conf")
		if err != nil {
			t.Fatal(err)
		}
		routers[r] = string(b)
	}
	between := link{"r2:eth2", "r3:eth2"}
	n := start(t, routers, link{"r1:eth1", "r2:eth1"}, link{"r1:eth2", "r3:eth1"}, between)
	for r := range routers {
		n.established(r, 4)
	}
	reachesBoth := func() {
		t.Helper()
		for from, l := range map[string][]string{"192.0.2.1": {"198.51.100.1", "203.0.113.1"}, "2001:db8:1::1": {"2001:db8:2::1", "2001:db8:3::1"}} {
			for _, to := range l {
				n.reaches("r1", from, to)
			}
		}
	}
	// The first provider is preferred, also for networks of the second.
	n.shows("r1", "show route 203.0.113.1 detail", "198.51.100.5 on eth1")
	n.shows("r1", "show route 2001:db8:3::1 detail", "2001:db8:12::2 on eth1")
	reachesBoth()

	n.cut(between)
	n.shows("r1", "show route 203.0.113.1 detail", "203.0.113.5 on eth2")
	n.shows("r1", "show route 2001:db8:3::1 detail", "2001:db8:13::2 on eth2")
	reachesBoth()
	for _, x := range []struct{ provider, customer, ours, other string }{
		{"r2", "198.51.100.6", "192.0.2.0/24", "203.0.113.0/24"},
		{"r2", "2001:db8:12::1", "2001:db8:1::/48", "2001:db8:3::/48"},
		{"r3", "203.0.113.6", "192.0.2.0/24", "198.51.100.0/24"},
		{"r3", "2001:db8:13::1", "2001:db8:1::/48", "2001:db8:2::/48"},
	} {
		command := "show bgp neighbor " + x.customer + " routes"
		n.shows(x.provider, command, x.ours)
		if out := n.run(x.provider, command); strings.Contains(out, x.other) {
			t.Errorf("%s got a route of the other provider from its customer:\n%s", x.provider, out)
		}
	}
}

// TestRouteReflector: the clients c1 and c2 have a session with the reflector
// only, between loopbacks. What c1 learns from outside gets to c2 as well.
//
//	outside --- c1 --- rr --- c2
func TestRouteReflector(t *testing.T) {
	// Loopbacks end with the number of the router, static routes lead to them.
	conf := func(own int, interfaces, static, groups string) string {
		return fmt.Sprintf(`system { host-name r%[1]d; }
interfaces { dum0 { family inet { address 10.94.0.%[1]d/32; address 10.95.%[1]d.1/32; } family inet6 { address 2001:db8:94::%[1]d/128; address 2001:db8:950%[1]d::1/128; } }
  %[2]s }
routing-options { router-id 10.94.0.%[1]d; autonomous-system 65000;
  static { 10.95.%[1]d.0/24 { discard; } 2001:db8:950%[1]d::/48 { discard; } %[3]s } }
policy-options {
  policy-statement NETWORKS { term all { from { route-filter 10.95.0.0/16 { match orlonger; } route-filter 2001:db8:9500::/40 { match orlonger; } } then accept; } }
}
protocols { bgp { %[4]s } }
`, own, interfaces, static, groups)
	}
	eth := func(name string, link, own int) string {
		return fmt.Sprintf("%s { family inet { address 10.93.%[2]d.%[3]d/24; } family inet6 { address 2001:db8:93%02[2]d::%[3]d/64; } }\n", name, link, own)
	}
	loopback := func(of, link, via int) string {
		return fmt.Sprintf("10.94.0.%[1]d/32 { next-hop 10.93.%[2]d.%[3]d; } 2001:db8:94::%[1]d/128 { next-hop 2001:db8:93%02[2]d::%[3]d; }\n", of, link, via)
	}
	internal := func(more string, peers ...int) string {
		s := "group internal { type internal; local-interface dum0; import NETWORKS; export NETWORKS; " + more
		for _, p := range peers {
			s += fmt.Sprintf(" neighbor 10.94.0.%[1]d; neighbor 2001:db8:94::%[1]d;", p)
		}
		return s + " }\n"
	}
	external := func(as, peer int) string {
		return fmt.Sprintf("group external { type external; peer-as %d; import NETWORKS; export NETWORKS; neighbor 10.93.1.%[2]d; neighbor 2001:db8:9301::%[2]d; }\n", as, peer)
	}
	// 1 is the reflector, 2 and 3 are clients, 4 is outside.
	n := start(t, map[string]string{
		"rr":      conf(1, eth("eth1", 2, 1)+eth("eth2", 3, 1), loopback(2, 2, 2)+loopback(3, 3, 3), internal("route-reflector-client;", 2, 3)),
		"c1":      conf(2, eth("eth1", 2, 2)+eth("eth2", 1, 2), loopback(1, 2, 1)+loopback(3, 2, 1), internal("next-hop-self;", 1)+external(65001, 4)),
		"c2":      conf(3, eth("eth1", 3, 3), loopback(1, 3, 1)+loopback(2, 3, 1), internal("", 1)),
		"outside": strings.Replace(conf(4, eth("eth1", 1, 4), "", external(65000, 2)), "autonomous-system 65000", "autonomous-system 65001", 1),
	}, link{"rr:eth1", "c1:eth1"}, link{"rr:eth2", "c2:eth1"}, link{"c1:eth2", "outside:eth1"})
	n.established("rr", 4)
	n.established("c1", 4)
	n.established("c2", 2)

	// The next hop is the other client, and not the reflector.
	n.shows("c2", "show route 10.95.2.1 detail", "10.94.0.2")
	n.shows("c2", "show route 2001:db8:9502::1 detail", "2001:db8:94::2")
	n.shows("c1", "show route 10.95.3.1 detail", "10.94.0.3")
	n.shows("c2", "show route 10.95.4.1", "65001")
	n.shows("c2", "show route 2001:db8:9504::1", "65001")
	for _, to := range []int{1, 2, 4} {
		n.reaches("c2", "10.95.3.1", fmt.Sprintf("10.95.%d.1", to))
		n.reaches("c2", "2001:db8:9503::1", fmt.Sprintf("2001:db8:950%d::1", to))
	}
}
