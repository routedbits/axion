//go:build topology

package topology

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/netif"
)

// base is what routers of most tests have in common. The number of a router is in
// its AS, in its addresses and in the networks behind it: 10.92.2.0/24 and
// 2001:db8:9202::/48 for 2. The number of a link is in the addresses on it:
// router 2 has 10.91.12.2 and 2001:db8:12::2 on link 12.
func base(own int, links ...int) string {
	s := fmt.Sprintf(`system { host-name r%[1]d; }
interfaces { dum0 { family inet { address 10.92.%[1]d.1/32; } family inet6 { address 2001:db8:920%[1]d::1/128; } } }
routing-options { router-id 10.92.%[1]d.1; autonomous-system 6500%[1]d;
  static { 10.92.%[1]d.0/24 { discard; } 2001:db8:920%[1]d::/48 { discard; } } }
policy-options { policy-statement ALL { term all { from protocol [ static bgp ]; then accept; } } }
`, own)
	for i, l := range links {
		s += fmt.Sprintf("interfaces { eth%[1]d { family inet { address 10.91.%[2]d.%[3]d/24; } family inet6 { address 2001:db8:%[2]d::%[3]d/64; } } }\n", i+1, l, own)
	}
	return s
}

// external is a session with a neighbor on a link, for both families.
func external(peer, link int, options string) string {
	return fmt.Sprintf("protocols { bgp { group to%[1]d { type external; peer-as 6500%[1]d; import ALL; export ALL; %[3]s neighbor 10.91.%[2]d.%[1]d; neighbor 2001:db8:%[2]d::%[1]d; } } }\n",
		peer, link, options)
}

// reachesNetwork checks both families, between the networks of two routers.
func (n network) reachesNetwork(router string, own, other int) time.Duration {
	n.t.Helper()
	return n.reaches(router, fmt.Sprintf("10.92.%d.1", own), fmt.Sprintf("10.92.%d.1", other)) +
		n.reaches(router, fmt.Sprintf("2001:db8:920%d::1", own), fmt.Sprintf("2001:db8:920%d::1", other))
}

// networkVia waits until a router uses a neighbor on a link for a network.
func (n network) networkVia(router string, network, link, via int) {
	n.t.Helper()
	n.shows(router, fmt.Sprintf("show route 10.92.%d.1 detail", network), fmt.Sprintf("10.91.%d.%d on", link, via))
	n.shows(router, fmt.Sprintf("show route 2001:db8:920%d::1 detail", network), fmt.Sprintf("2001:db8:%d::%d on", link, via))
}

// lacks waits until a router has no route to a network.
func (n network) lacks(router string, network int) {
	n.t.Helper()
	for _, to := range []string{fmt.Sprintf("10.92.%d.0/24", network), fmt.Sprintf("2001:db8:920%d::/48", network)} {
		address := strings.NewReplacer(".0/24", ".1", "::/48", "::1").Replace(to)
		n.until(router+" has no route to "+to, func() (bool, string) {
			out := n.run(router, "show route "+address)
			return !strings.Contains(out, to), out
		})
	}
}

// TestLoadSharing: two equal paths are both used, and one of them is enough.
//
//	   b
//	  / \
//	a     d
//	  \ /
//	   c
func TestLoadSharing(t *testing.T) {
	const share = "routing-options { forwarding-table { multipath 4; } }\n"
	n := start(t, map[string]string{
		"a": base(1, 12, 13) + share + external(2, 12, "bfd;") + external(3, 13, "bfd;"),
		"b": base(2, 12, 24) + external(1, 12, "bfd;") + external(4, 24, "bfd;"),
		"c": base(3, 13, 34) + external(1, 13, "bfd;") + external(4, 34, "bfd;"),
		"d": base(4, 24, 34) + share + external(2, 24, "bfd;") + external(3, 34, "bfd;"),
	}, link{"a:eth1", "b:eth1"}, link{"a:eth2", "c:eth1"}, link{"b:eth2", "d:eth1"}, link{"c:eth2", "d:eth2"})
	n.established("a", 4)
	n.established("d", 4)
	// The kernel chooses by address, so ask it about many.
	uses := func(ways ...string) {
		t.Helper()
		for _, to := range []string{"10.92.4.%d", "2001:db8:9204::%d"} {
			n.until(fmt.Sprintf("a uses %v for %s", ways, to), func() (bool, string) {
				var ask strings.Builder
				for i := range 40 {
					fmt.Fprintf(&ask, "ip route get "+to+"\n", i+1)
				}
				out := docker(t, "exec", prefix+"a", "sh", "-c", ask.String())
				used := 0
				for _, w := range ways {
					if strings.Contains(out, "dev "+w) {
						used++
					}
				}
				return used == len(ways) && strings.Count(out, "dev eth1") == 0 == (ways[0] != "eth1"), out
			})
		}
	}
	uses("eth1", "eth2")
	n.reachesNetwork("a", 1, 4)
	n.silence("b")
	uses("eth2")
	n.reachesNetwork("a", 1, 4)
	n.revive("b")
	uses("eth1", "eth2")
}

// TestAddPath: two clients of a reflector have the same network. The third learns
// of both, which it needs to share traffic or to switch over at once.
//
//	b --- a --- c
//	      |
//	      d
func TestAddPath(t *testing.T) {
	internal := func(peer, link int, options, family string) string {
		return fmt.Sprintf(`protocols { bgp { group in%[1]d { type internal; import ALL; export ALL; %[3]s
  neighbor 10.91.%[2]d.%[1]d { family inet { %[4]s } } neighbor 2001:db8:%[2]d::%[1]d { family inet6 { %[4]s } } } } }
`, peer, link, options, family)
	}
	const same = "routing-options { autonomous-system 65000; }\n"
	const both = "routing-options { static { 10.92.9.0/24 { discard; } 2001:db8:9209::/48 { discard; } } }\n"
	n := start(t, map[string]string{
		"a": base(1, 12, 13, 14) + same + internal(2, 12, "route-reflector-client; next-hop-self;", "") +
			internal(3, 13, "route-reflector-client; next-hop-self;", "") + internal(4, 14, "route-reflector-client;", "add-path send;"),
		"b": base(2, 12) + same + both + internal(1, 12, "", ""),
		"c": base(3, 13) + same + both + internal(1, 13, "", ""),
		"d": base(4, 14) + same + internal(1, 14, "", "add-path receive;") +
			// The next hops are the other clients.
			"routing-options { static { 10.91.0.0/16 { next-hop 10.91.14.1; } 2001:db8:12::/64 { next-hop 2001:db8:14::1; } 2001:db8:13::/64 { next-hop 2001:db8:14::1; } } }\n",
	}, link{"a:eth1", "b:eth1"}, link{"a:eth2", "c:eth1"}, link{"a:eth3", "d:eth1"})
	n.established("a", 6)
	n.shows("d", "show route 10.92.9.1 detail", "10.91.12.2", "10.91.13.3")
	n.shows("d", "show route 2001:db8:9209::1 detail", "2001:db8:12::2", "2001:db8:13::3")
}

// TestPathMTU: a link in the middle is smaller than the others. Its router reports
// that, and later does not.
func TestPathMTU(t *testing.T) {
	far := func(via string, link int) string {
		return fmt.Sprintf("static { 10.91.%[1]d.0/24 { next-hop 10.91.%[2]s; } 2001:db8:%[1]d::/64 { next-hop 2001:db8:%[3]s; } } }\n", link, strings.Replace(via, "/", ".", 1), strings.Replace(via, "/", "::", 1))
	}
	red := base(1, 12) + "routing-instances { red { interface eth1; routing-options { " + far("12/2", 23) + "} }\n"
	n := start(t, map[string]string{
		"a": red,
		"b": base(2, 12, 23) + "interfaces { eth2 { mtu 1400; } }\n",
		"c": base(3, 23) + "interfaces { eth1 { mtu 1400; } }\nrouting-options { " + far("23/2", 12),
	}, link{"a:eth1", "b:eth1"}, link{"b:eth2", "c:eth1"})
	for _, x := range [][2]string{{"10.91.23.3", "10.91.12.2"}, {"2001:db8:23::3", "2001:db8:12::2"}} {
		n.shows("a", "ping "+x[0]+" instance red path-mtu", "1400 bytes got through, 1401 did not.\n"+x[1]+" has reported the MTU 1400.\n")
	}
	docker(t, "exec", prefix+"b", "nft", `table inet hole {
  chain out { type filter hook output priority 0; icmp type destination-unreachable drop; icmpv6 type packet-too-big drop; }
}`)
	for _, to := range []string{"10.91.23.3", "2001:db8:23::3"} {
		n.shows("a", "ping "+to+" instance red path-mtu", "1400 bytes got through, 1401 did not.\nNo router has reported a limit.\n")
	}
}

// TestRPKI: a neighbor announces three networks, and what is accepted follows the
// data of the RPKI cache, which runs next to it.
func TestRPKI(t *testing.T) {
	n := start(t, map[string]string{
		"a": base(1, 12) + `routing-options { rpki { server cache { address 10.91.12.2; refresh-time 1; retry-time 1; } } }
policy-options { policy-statement CLEAN { term invalid { from rpki invalid; then reject; } term all { then accept; } } }
` + strings.Replace(external(2, 12, ""), "import ALL", "import CLEAN", 1),
		"b": base(2, 12) + external(1, 12, "") + "routing-options { static { 10.92.8.0/24 { discard; } 2001:db8:9208::/48 { discard; } 10.92.9.0/24 { discard; } 2001:db8:9209::/48 { discard; } } }\n",
	}, link{"a:eth1", "b:eth1"})
	dir := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(dir, "cache"), "../rtr/cache")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	docker(t, "cp", filepath.Join(dir, "cache"), prefix+"b:/usr/bin/rpki-cache")
	// owners says who may announce 8 and 9. Nobody knows anything about 2.
	owners := func(eight, nine int) {
		t.Helper()
		docker(t, "exec", prefix+"b", "sh", "-c", fmt.Sprintf(
			`printf '10.92.8.0/24 24 %[1]d\n2001:db8:9208::/48 48 %[1]d\n10.92.9.0/24 24 %[2]d\n2001:db8:9209::/48 48 %[2]d\n' >/tmp/new && mv /tmp/new /tmp/origins`, eight, nine))
	}
	owners(65002, 65007)
	docker(t, "exec", "-d", prefix+"b", "rpki-cache", "/tmp/origins")
	n.established("a", 2)
	n.lacks("a", 9)
	n.networkVia("a", 8, 12, 2)
	n.networkVia("a", 2, 12, 2)

	owners(65007, 65002)
	n.lacks("a", 8)
	n.networkVia("a", 9, 12, 2)
	n.networkVia("a", 2, 12, 2)
}

// TestCheckedGateways: static routes and no BGP. The gateway dies behind a link
// that stays up, and the backup takes over until it is back.
//
//	   b
//	  / \
//	a     d
//	  \ /
//	   c
func TestCheckedGateways(t *testing.T) {
	route := func(network, link1, via1, link2, via2 int) string {
		s := ""
		for _, f := range [][3]string{{"10.92.%d.0/24", "10.91.%d.%d"}, {"2001:db8:920%d::/48", "2001:db8:%d::%d"}} {
			s += fmt.Sprintf("routing-options { static { "+f[0]+" { next-hop "+f[1]+"; check { enable; } backup 1 { next-hop "+f[1]+"; } } } }\n",
				network, link1, via1, link2, via2)
		}
		return s
	}
	simple := func(network, link, via int) string {
		return fmt.Sprintf("routing-options { static { 10.92.%[1]d.0/24 { next-hop 10.91.%[2]d.%[3]d; } 2001:db8:920%[1]d::/48 { next-hop 2001:db8:%[2]d::%[3]d; } } }\n", network, link, via)
	}
	n := start(t, map[string]string{
		"a": base(1, 12, 13) + route(4, 12, 2, 13, 3),
		"b": base(2, 12, 24) + simple(1, 12, 1) + simple(4, 24, 4),
		"c": base(3, 13, 34) + simple(1, 13, 1) + simple(4, 34, 4),
		"d": base(4, 24, 34) + route(1, 24, 2, 34, 3),
	}, link{"a:eth1", "b:eth1"}, link{"a:eth2", "c:eth1"}, link{"b:eth2", "d:eth1"}, link{"c:eth2", "d:eth2"})
	n.networkVia("a", 4, 12, 2)
	n.reachesNetwork("a", 1, 4)

	n.silence("b")
	if d := n.reachesNetwork("a", 1, 4); d > 25*time.Second {
		t.Errorf("traffic was interrupted for %v", d)
	} else {
		t.Logf("traffic was interrupted for %v", d.Round(100*time.Millisecond))
	}
	n.networkVia("a", 4, 13, 3)

	n.revive("b")
	n.networkVia("a", 4, 12, 2)
	n.networkVia("d", 1, 24, 2)
	n.reachesNetwork("a", 1, 4)
}

// TestRoles: policies that accept everything would make a customer pass routes
// from one provider on to the other. The roles prevent it. Communities arrive as
// they were sent, and sessions work with TTL security.
//
//	b (provider) --- a (customer) --- c (provider)
func TestRoles(t *testing.T) {
	const mark = `policy-options {
  community PLAIN { members 65002:7; }
  community LARGE { members 65002:1:7; }
  policy-statement MARK { term all { from protocol static; then { community { add [ PLAIN LARGE ]; } accept; } } }
}
`
	n := start(t, map[string]string{
		"a": base(1, 12, 13) + external(2, 12, "role customer; role-strict; ttl-security;") + external(3, 13, "role customer; role-strict; ttl-security;"),
		"b": base(2, 12) + mark + strings.Replace(external(1, 12, "role provider; ttl-security;"), "export ALL", "export MARK", 1),
		"c": base(3, 13) + external(1, 13, "role provider; ttl-security;"),
	}, link{"a:eth1", "b:eth1"}, link{"a:eth2", "c:eth1"})
	n.established("a", 4)
	n.networkVia("c", 1, 13, 1)
	n.networkVia("a", 2, 12, 2)
	n.networkVia("a", 3, 13, 3)
	n.lacks("c", 2)
	n.lacks("b", 3)
	n.shows("a", "show route 10.92.2.1 detail", "65002:7", "65002:1:7")
	n.shows("a", "show route 2001:db8:9202::1 detail", "65002:7", "65002:1:7")
}

// TestDynamicNeighbors: a router accepts neighbors from a range that it does not
// know one by one, and they reach each other through it.
//
//	b --- a --- c
func TestDynamicNeighbors(t *testing.T) {
	n := start(t, map[string]string{
		"a": base(1, 12, 13) + `protocols { bgp { group servers { type external; import ALL; export ALL;
  listen-range 10.91.0.0/16; listen-range 2001:db8:12::/64 { peer-as 65002; } listen-range 2001:db8:13::/64 { peer-as 65007; } } } }
`,
		"b": base(2, 12) + external(1, 12, ""),
		"c": base(3, 13) + external(1, 13, ""),
	}, link{"a:eth1", "b:eth1"}, link{"a:eth2", "c:eth1"})
	n.established("b", 2)
	n.established("c", 1) // over IPv6, another AS is expected
	n.reaches("b", "10.92.2.1", "10.92.3.1")
	n.reaches("b", "2001:db8:9202::1", "2001:db8:9201::1")
	if out := n.run("c", "show bgp"); strings.Count(out, "Established") != 1 {
		t.Errorf("a neighbor with the wrong AS was accepted:\n%s", out)
	}
}

// TestWireGuard: BGP inside of a tunnel over IPv6. The other end restarts, and
// everything comes back by itself.
func TestWireGuard(t *testing.T) {
	var private, public [2]string
	for i := range 2 {
		var err error
		if private[i], public[i], err = netif.GenerateKey(); err != nil {
			t.Fatal(err)
		}
	}
	conf := func(own, peer int) string {
		return base(own, 12) + fmt.Sprintf(`interfaces { wg0 {
  family inet { address 10.91.50.%[1]d/24; } family inet6 { address 2001:db8:50::%[1]d/64; }
  wireguard { private-key %[3]s; listen-port 51820;
    peer other { public-key %[4]s; endpoint "[2001:db8:12::%[2]d]:51820"; allowed-ips [ 10.0.0.0/8 2001:db8::/32 ]; persistent-keepalive 5; } } } }
`, own, peer, private[own-1], public[peer-1]) + external(peer, 50, "")
	}
	n := start(t, map[string]string{"a": conf(1, 2), "b": conf(2, 1)}, link{"a:eth1", "b:eth1"})
	n.established("a", 2)
	n.networkVia("a", 2, 50, 2)
	n.reachesNetwork("a", 1, 2)

	docker(t, "restart", prefix+"b")
	n.established("b", 2)
	n.reachesNetwork("a", 1, 2)
}

// TestRouterAdvertisements: hosts find their address and router by themselves, one of them
// in a routing instance, and are told when the router is none any more.
//
//	h1 --- r1 --- h2
func TestRouterAdvertisements(t *testing.T) {
	n := start(t, map[string]string{
		"r1": base(1, 12, 13) + `routing-instances { red { interface eth2; } }
protocols { router-advertisement { interface eth1 { interval 4; default-lifetime 9000; } interface eth2 { interval 4; } } }
`,
		"h1": host, "h2": host,
	}, link{"r1:eth1", "h1:eth1"}, link{"r1:eth2", "h2:eth1"})
	// The kernel writes addresses without colons.
	kernel := func(what, host, file, want string, there bool) {
		t.Helper()
		n.until(host+": "+what, func() (bool, string) {
			out := docker(t, "exec", prefix+host, "cat", "/proc/net/"+file)
			for l := range strings.Lines(out) {
				if strings.HasPrefix(l, want) && strings.Contains(l, " eth1") {
					return there, out
				}
			}
			return !there, out
		})
	}
	const zero = "00000000000000000000000000000000"
	gateway := zero + " 00 " + zero + " 00 fe80"
	kernel("address in the prefix", "h1", "if_inet6", "20010db800120000", true)
	kernel("address in the prefix", "h2", "if_inet6", "20010db800130000", true)
	kernel("default router", "h1", "ipv6_route", gateway, true)
	kernel("default router", "h2", "ipv6_route", gateway, true)

	// Without a goodbye, it would stay for hours.
	n.configure("r1", "delete protocols router-advertisement interface eth1")
	kernel("default router is gone", "h1", "ipv6_route", gateway, false)
	kernel("default router is still there", "h2", "ipv6_route", gateway, true)
}
