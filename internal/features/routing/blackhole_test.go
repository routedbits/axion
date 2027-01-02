package routing

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/internal/vrf"
)

// blackholePolicies are those of the manual: see "Honor blackhole requests" in docs/policy.md.
const blackholePolicies = `policy-options {
  community BLACKHOLE { members blackhole; }
  community NO-EXPORT { members no-export; }
  community HONORED { members 65000:666; }
  policy-statement CUSTOMER {
    term clean { then { community { delete HONORED; } } }
    term blackhole {
      from { community BLACKHOLE; route-filter 198.19.0.0/16 { match longer; } route-filter 2001:db8:19::/48 { match longer; } }
      except { route-filter 0.0.0.0/0 { upto 31; } route-filter ::/0 { upto 127; } }
      then { next-hop discard; community { add [ HONORED NO-EXPORT ]; } accept; }
    }
    term other-blackhole { from community BLACKHOLE; then reject; }
    term prefixes { from { route-filter 198.19.0.0/16 { upto 24; } route-filter 2001:db8:19::/48; } then accept; }
  }
  policy-statement INTERNAL {
    term blackhole {
      from community HONORED;
      except { route-filter 0.0.0.0/0 { upto 31; } route-filter ::/0 { upto 127; } }
      then { next-hop discard; accept; }
    }
    term rest { then accept; }
  }
  policy-statement PROVIDER { term clean { then { community { delete HONORED; } accept; } } }
  policy-statement ALL { term a { then accept; } }
  policy-statement LEARNED { term a { from protocol bgp; then accept; } }
}
`

// TestBlackholeRequests: what a neighbor asks for is dropped, also in another instance that has
// its routes, and nothing else is.
func TestBlackholeRequests(t *testing.T) {
	ip := cables(t)
	k := netif.Kernel{}
	if err := k.CreateInstance("red"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k.Delete(vrf.Device("red")) })
	session := func(port string) string { return "{ port " + port + "; passive; family inet; family inet6; }" }
	d := runAll(t, Render(parse(t, blackholePolicies+`
routing-options { router-id 192.0.2.1; autonomous-system 65000; forwarding-table { multipath 4; }
  static { 10.99.0.0/24 { next-hop 10.77.1.2; } } }
protocols { bgp {
  group customers { type external; peer-as 64501; multihop 2; local-address 127.0.0.1; import CUSTOMER; neighbor 127.0.0.2 `+session("17941")+` }
  group providers { type external; peer-as 64510; next-hop-unchanged; multihop 2; local-address 127.0.0.1; import PROVIDER; export LEARNED; neighbor 127.0.0.3 `+session("17942")+` }
  group core { type internal; local-address 127.0.0.1; neighbor 127.0.0.4 `+session("17943")+` }
} }
routing-instances { red { import-from default { policy ALL; } } }`)))
	const request = " { bgp_community.add((65535,666)); };"
	// The next hop is known through another route, as with internal sessions.
	far := func(name, address, port, as, routes4, routes6 string) bird.Daemon {
		return run(t, `router id `+address+`; protocol device {}
protocol static { ipv4; `+routes4+` } protocol static { ipv6; `+routes6+` }
protocol bgp `+name+` { local `+address+` port `+port+` as `+as+`; neighbor 127.0.0.1 as 65000; multihop; connect delay time 1; connect retry time 1; error wait time 1, 1;
  ipv4 { import all; export filter { if source != RTS_STATIC then reject; bgp_next_hop = 10.99.0.2; accept; }; };
  ipv6 { import all; export filter { if source != RTS_STATIC then reject; bgp_next_hop = 2001:db8:77:1::2; accept; }; }; }`)
	}
	far("customer", "127.0.0.2", "17941", "64501", `route 198.19.0.0/24 blackhole; route 198.19.0.66/32 blackhole`+request+` route 198.19.0.67/32 blackhole;
route 198.19.1.0/24 blackhole`+request+` route 203.0.113.7/32 blackhole`+request,
		`route 2001:db8:19::/48 blackhole; route 2001:db8:19::66/128 blackhole`+request+` route 2001:db8:20::7/128 blackhole`+request)
	// Somebody else marks routes as requests, also with the community of this network.
	const forged = " { bgp_community.add((65535,666)); bgp_community.add((65000,666)); };"
	provider := far("provider", "127.0.0.3", "17942", "64510", "route 203.0.113.0/24 blackhole"+forged+" route 203.0.113.9/32 blackhole"+forged, "route 2001:db8:30::9/128 blackhole"+forged)
	// Another router of this network, with the other example of the manual. Only one BIRD can have the usual port.
	core := run(t, strings.NewReplacer("local 127.0.0.4 as", "connect delay time 1; connect retry time 1; local 127.0.0.4 port 17943 as").Replace(Render(parse(t, blackholePolicies+`
routing-options { router-id 192.0.2.4; autonomous-system 65000; static { 10.99.0.0/24 { next-hop 10.77.1.2; } } }
protocols { bgp { group core { type internal; local-address 127.0.0.4; import INTERNAL; neighbor 127.0.0.1 { family inet; family inet6; } } } }`))))

	routes := func(d bird.Daemon, instance string) (out string) {
		l, _ := d.Routes(t.Context(), bird.RouteQuery{Instance: instance}) // BIRD may be starting
		for _, r := range l.Routes {
			if r.Protocol == "BGP" {
				out += r.Prefix + " " + strings.TrimSpace(r.Type+" "+strings.Join(r.NextHops, " ")) + "\n"
			}
		}
		return out
	}
	const want = `198.19.0.0/24 unicast 10.77.1.2 on eth90
198.19.0.66/32 blackhole
2001:db8:19::/48 unicast 2001:db8:77:1::2 on eth90
2001:db8:19::66/128 blackhole
203.0.113.0/24 unicast 10.77.1.2 on eth90
203.0.113.9/32 unicast 10.77.1.2 on eth90
2001:db8:30::9/128 unicast 2001:db8:77:1::2 on eth90
`
	for _, instance := range []string{"", "red"} {
		eventually(t, "routes of instance "+instance, sorted(want), func() string { return sorted(routes(d, instance)) })
	}
	eventually(t, "routes of another router of the network", sorted(want), func() string { return sorted(routes(core, "")) })
	// The kernel drops packets to these addresses only.
	way := func(instance, address string) string {
		options := &netlink.RouteGetOptions{}
		if instance != "" {
			options.VrfName = vrf.Device(instance)
		}
		l, err := netlink.RouteGetWithOptions(net.ParseIP(address), options)
		switch {
		case errors.Is(err, unix.EINVAL): // what the kernel says for a route to nowhere
			return "dropped"
		case err != nil || len(l) == 0:
			return fmt.Sprint("no route: ", err)
		}
		link, err := netlink.LinkByIndex(l[0].LinkIndex)
		if err != nil {
			return err.Error()
		}
		return link.Attrs().Name
	}
	dropped := func() {
		t.Helper()
		for _, instance := range []string{"", "red"} {
			for _, x := range [][2]string{{"198.19.0.66", "dropped"}, {"198.19.0.67", "eth90"}, {"2001:db8:19::66", "dropped"}, {"2001:db8:19::67", "eth90"}} {
				eventually(t, "the way to "+x[0]+" in instance "+instance, x[1], func() string { return way(instance, x[0]) })
			}
		}
	}
	dropped()
	// The routes stay as they are if the way to the neighbor changes.
	ip("addr add 10.99.0.1/24 dev eth91")
	eventually(t, "the way to others changes", "198.19.0.0/24 unicast 10.99.0.2 on eth91", func() string {
		first, _, _ := strings.Cut(sorted(routes(d, "")), "\n")
		return first
	})
	if got, _ := route(t, d, "198.19.0.66/32"); got != "blackhole" {
		t.Errorf("after the next hop has changed, the route is %s", got)
	}
	if got, _ := route(t, d, "2001:db8:19::66/128"); got != "blackhole" {
		t.Errorf("after the next hop has changed, the route is %s", got)
	}
	// Other networks hear nothing of it.
	prefixes := func(d bird.Daemon) string {
		var out strings.Builder
		for l := range strings.Lines(routes(d, "")) {
			p, _, _ := strings.Cut(l, " ")
			out.WriteString(p + "\n")
		}
		return sorted(out.String())
	}
	eventually(t, "routes of the provider", sorted("198.19.0.0/24\n2001:db8:19::/48\n"), func() string { return prefixes(provider) })
}

// sorted brings lines in order.
func sorted(text string) string {
	l := strings.Split(strings.TrimSpace(text), "\n")
	slices.Sort(l)
	return strings.Join(l, "\n")
}

// TestDiscardByPolicy: where it can be used, and how it is written.
func TestDiscardByPolicy(t *testing.T) {
	conf := func(use string) *config.Node {
		return parse(t, `policy-options { policy-statement P { parameter to { default discard; } term a { then { next-hop $to; accept; } } } policy-statement OUTER { term a { then { apply P; } } } }
routing-options { router-id 192.0.2.1; autonomous-system 65000; `+use)
	}
	group := func(text string) string {
		return "} protocols { bgp { group g { type external; peer-as 65001; neighbor 192.0.2.2; " + text + " } } }"
	}
	const refused = "next-hop discard is for policies that import routes"
	testutil.WantErrors(t, Feature{}.Validate(conf(group("import OUTER; export P(to=192.0.2.9);"))))
	testutil.WantErrors(t, Feature{}.Validate(conf(group("import P; export OUTER;"))), "neighbor 192.0.2.2: export OUTER: term a: term a: "+refused)
	testutil.WantErrors(t, Feature{}.Validate(conf("forwarding-table { export P; } }")), "forwarding-table export P: term a: "+refused)
	testutil.WantErrors(t, Feature{}.Validate(conf(group("import P(to=drop);"))), `"drop" is neither an address nor discard`)
}
