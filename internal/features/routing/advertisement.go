package routing

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/vrf"
)

const (
	advertisement = "router-advertisement"
	raInterval    = 600 // seconds, the default of BIRD
)

// advertisementNodes make this router the one that hosts find by themselves. It follows
// the instance of the interface, so there are none in routing-instances.
func advertisementNodes() *schema.Node {
	seconds := func(name, help string, lo, hi uint64) *schema.Node { return leaf(name, help, schema.Uint(lo, hi)) }
	return box("protocols", "Routing protocols",
		box(advertisement, "Tell hosts on connected networks their IPv6 prefix and router. IPv4 has nothing like it. The routing instance is that of the interface",
			list("interface", "ethN or a unit of it", interfaces.NameType,
				list("prefix", "Tell only these of the prefixes that the interface has an address in. Default: all of them", schema.Prefix,
					flag("no-autonomous", "Hosts do not choose an address in it by themselves"),
					flag("no-on-link", "Hosts reach the others in it through this router"),
					seconds("valid-lifetime", "Seconds that an address in it is valid. Default: 86400", 0, 4294967295),
					seconds("preferred-lifetime", "Seconds that it is used for new connections. Default: 14400", 0, 4294967295)),
				leafList("name-server", "IPv6 address of a name server", schema.Address),
				leafList("search-domain", "Domain that hosts add to short names", schema.Domain),
				flag("managed", "Hosts get addresses with DHCPv6"),
				flag("other-config", "Hosts get other settings with DHCPv6"),
				leaf("mtu", "MTU that hosts use on this network", schema.Uint(1280, 9216)),
				seconds("default-lifetime", "Seconds that hosts use this router as their default. 0: not as the default. Default: three times the interval", 0, 9000),
				leaf("preference", "Which router hosts prefer if there are several. Default: medium", schema.Enum("low", "medium", "high")),
				seconds("interval", "Longest time in seconds between two messages. Default: 600", 4, 1800))))
}

func validateAdvertisements(c *config.Node, fail func(string, ...any)) {
	for _, i := range c.Get("protocols", advertisement).Entries("interface") {
		fail := func(format string, a ...any) { fail("protocols "+advertisement+" interface "+i.Key+": "+format, a...) }
		if !strings.HasPrefix(i.Key, "eth") {
			fail("only ethN and its units have hosts that listen")
			continue
		}
		own := interfaces.Find(c, i.Key)
		if own == nil {
			fail("the interface is not configured")
			continue
		}
		v6 := own.Entry("family", "inet6")
		if v6.Has("autoconf") || v6.Has("dhcp") {
			fail("the interface gets its own address from another router or server, so it cannot be the router of this network")
		}
		var has []string
		for _, a := range v6.Entries("address") {
			has = append(has, netip.MustParsePrefix(a.Key).Masked().String())
		}
		for _, p := range i.Entries("prefix") {
			switch prefix := netip.MustParsePrefix(p.Key); {
			case prefix.Addr().Is4():
				fail("prefix %s: has to be IPv6", p.Key)
			case !slices.Contains(has, p.Key):
				fail("prefix %s: the interface has no address in it", p.Key)
			case prefix.Bits() != 64 && !p.Has("no-autonomous"):
				fail("prefix %s: hosts only choose addresses in a /64. Use no-autonomous for others", p.Key)
			}
			if p.Int("preferred-lifetime", 14400) > p.Int("valid-lifetime", 86400) {
				fail("prefix %s: the preferred-lifetime must not be longer than the valid-lifetime", p.Key)
			}
		}
		for _, a := range i.Strs("name-server") {
			if ip := netip.MustParseAddr(a); ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
				fail("name-server %s: has to be the IPv6 address of a host", a)
			}
		}
		if d, interval := i.Int("default-lifetime", 3*raInterval), i.Int("interval", raInterval); i.Has("default-lifetime") && d != 0 && d < interval {
			fail("default-lifetime must be 0 or at least the interval, which is %d", interval)
		}
	}
}

// renderAdvertisements has one protocol for each interface, so that a change on one does
// not concern the others. Hosts are told when one of them ends.
func renderAdvertisements(w *writer, c *config.Node) {
	for _, i := range c.Get("protocols", advertisement).Entries("interface") {
		var b strings.Builder
		add := func(format string, a ...any) { fmt.Fprintf(&b, " "+format+";", a...) }
		interval := i.Int("interval", raInterval)
		add("max ra interval %d", interval)
		add("min ra interval %d", max(3, interval/3))
		add("default lifetime %d", i.Int("default-lifetime", 3*interval))
		if p := i.Str("preference"); p != "" {
			add("default preference %s", p)
		}
		if i.Has("managed") {
			add("managed yes")
		}
		if i.Has("other-config") {
			add("other config yes")
		}
		if mtu := i.Str("mtu"); mtu != "" {
			add("link mtu %s", mtu)
		}
		prefixes := i.Entries("prefix")
		for _, p := range prefixes {
			add("prefix %s { autonomous %s; onlink %s; valid lifetime %d; preferred lifetime %d; }", p.Key, yes(!p.Has("no-autonomous")), yes(!p.Has("no-on-link")),
				p.Int("valid-lifetime", 86400), p.Int("preferred-lifetime", 14400))
		}
		if len(prefixes) > 0 {
			add("prefix ::/0 { skip; }")
		}
		for _, a := range i.Strs("name-server") {
			add("rdnss %s", a)
		}
		for _, d := range i.Strs("search-domain") {
			add("dnssl %q", d)
		}
		in := instance{Instance: vrf.Instance{Name: vrf.Of(c, i.Key)}}
		w.line("protocol radv ra_%s { %s interface %q {%s }; }", strings.ReplaceAll(i.Key, ".", "_"), in.vrf(), i.Key, b.String())
	}
}

func yes(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
