package routing

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/vrf"
)

const (
	advertisement = "router-advertisement"
	raInterval    = 600 // seconds, the default of BIRD
	raValid       = 86400
	raPreferred   = 14400
	// raSize is what fits into a message. BIRD stops at 1024 bytes and leaves out the rest.
	// Some room is for prefixes that have gone, which hosts are told for a while.
	raSize = 1024 - 4*raPrefix
	// raPrefix is the size of a prefix in it.
	raPrefix = 32
)

// advertised lists the prefixes of an interface, longest first.
func advertised(own *config.Node) (out []netip.Prefix) {
	for _, a := range own.Entry("family", "inet6").Entries("address") {
		if p := netip.MustParsePrefix(a.Key).Masked(); !p.Addr().IsLinkLocalUnicast() && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.SortStableFunc(out, func(a, b netip.Prefix) int { return b.Bits() - a.Bits() })
	return out
}

// lifetimes returns how long addresses in a prefix are valid and preferred.
func lifetimes(p *config.Node) (valid, preferred int) {
	valid = p.Int("valid-lifetime", raValid)
	return valid, p.Int("preferred-lifetime", min(raPreferred, valid))
}

// messageSize is the size of the message with all its options, which are multiples of 8.
func messageSize(i *config.Node, prefixes int) int {
	n := 16 + 8 + raPrefix*prefixes // with the MTU
	if l := i.Strs("name-server"); len(l) > 0 {
		n += 8 + 16*len(l)
	}
	if l := i.Strs("search-domain"); len(l) > 0 {
		domains := 0
		for _, d := range l {
			domains += len(d) + 2
		}
		n += 8 + (domains+7)/8*8
	}
	if i.Has("nat64-prefix") {
		n += 16
	}
	return n
}

// prefixLengths are those that a prefix for NAT64 can have (RFC 6052), at the place of their
// number in the option.
var prefixLengths = []int{96, 64, 56, 48, 40, 32}

// nat64Option is the option that tells hosts the prefix for NAT64 (RFC 8781). BIRD does not
// know it by name. Like the router itself, it is valid for three intervals.
func nat64Option(p netip.Prefix, interval int) string {
	// Units of 8 seconds are also the 3 bits for the length of the prefix.
	lifetime := (3*interval + 7) / 8 * 8
	b := p.Addr().As16()
	out := fmt.Sprintf("custom option type 38 value hex:%02x:%02x", lifetime>>8, lifetime&0xff|slices.Index(prefixLengths, p.Bits()))
	for _, x := range b[:12] {
		out += fmt.Sprintf(":%02x", x)
	}
	return out
}

// advertisementNodes make this router the one that hosts find by themselves. It follows
// the instance of the interface, so there are none in routing-instances.
func advertisementNodes() *schema.Node {
	seconds := func(name, help string, lo, hi uint64) *schema.Node { return leaf(name, help, schema.Uint(lo, hi)) }
	return box("protocols", "Routing protocols",
		box(advertisement, "IPv6 router advertisements to hosts, in the routing instance of the interface",
			list("interface", "Interface: ethN, bondN, bridgeN, l2tpN, vxlanN, or a unit", interfaces.NameType,
				list("prefix", "Prefix to advertise, must be configured on the interface (default: all)", schema.Prefix,
					flag("no-autonomous", "Hosts do not use the prefix for SLAAC"),
					flag("no-on-link", "Hosts send traffic for the prefix through this router"),
					seconds("valid-lifetime", "Valid lifetime of addresses in seconds (default: 86400)", 0, 4294967295),
					seconds("preferred-lifetime", "Preferred lifetime of addresses in seconds (default: 14400, at most the valid-lifetime)", 0, 4294967295)),
				leafList("name-server", "IPv6 address of a DNS resolver", schema.Address),
				leafList("search-domain", "DNS search domain for hosts", schema.Domain),
				leaf("nat64-prefix", "NAT64 prefix for hosts (PREF64), of this or another router", schema.Prefix),
				flag("managed", "Managed flag: hosts obtain addresses with DHCPv6"),
				flag("other-config", "Other-config flag: hosts obtain other settings with DHCPv6"),
				leaf("mtu", "MTU for hosts on this network", schema.Uint(1280, 9216)),
				seconds("default-lifetime", "Lifetime as default router in seconds, 0: no default router (default: three times the interval)", 0, 9000),
				leaf("preference", "Preference of this router, if there are several (default: medium)", schema.Enum("low", "medium", "high")),
				seconds("interval", "Maximum interval between advertisements in seconds (default: 600)", 4, 1800))))
}

func validateAdvertisements(c *config.Node, fail func(string, ...any)) {
	for _, i := range c.Get("protocols", advertisement).Entries("interface") {
		fail := func(format string, a ...any) { fail("protocols "+advertisement+" interface "+i.Key+": "+format, a...) }
		if !interfaces.HasHosts(i.Key) {
			fail("only ethN, bondN, bridgeN, l2tpN, vxlanN and their units have hosts that listen")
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
			continue
		}
		has := advertised(own)
		if len(has) == 0 {
			fail("the interface needs an IPv6 address that is not link-local")
			continue
		}
		for _, p := range i.Entries("prefix") {
			switch prefix := netip.MustParsePrefix(p.Key); {
			case prefix.Addr().Is4():
				fail("prefix %s: has to be IPv6", p.Key)
			case !slices.Contains(has, prefix):
				fail("prefix %s: the interface has no address in it", p.Key)
			case prefix.Bits() != 64 && !p.Has("no-autonomous"):
				fail("prefix %s: hosts only choose addresses in a /64. Use no-autonomous for others", p.Key)
			}
			if valid, preferred := lifetimes(p); preferred > valid {
				fail("prefix %s: the preferred-lifetime must not be longer than the valid-lifetime", p.Key)
			}
		}
		for _, a := range i.Strs("name-server") {
			if ip := netip.MustParseAddr(a); ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
				fail("name-server %s: has to be the IPv6 address of a host", a)
			}
		}
		if s := i.Str("nat64-prefix"); s != "" {
			if p := netip.MustParsePrefix(s); p.Addr().Is4() || !slices.Contains(prefixLengths, p.Bits()) {
				fail("nat64-prefix %s: has to be an IPv6 prefix of 32, 40, 48, 56, 64 or 96 bits", s)
			} else if a := p.Addr(); a.As16()[8] != 0 {
				fail("nat64-prefix %s: bits 64 to 71 have to be zero (RFC 6052)", s)
			} else if a.IsMulticast() || a.IsLinkLocalUnicast() || p.Contains(netip.IPv6Unspecified()) || a.Is4In6() {
				fail("nat64-prefix %s cannot be routed", s)
			}
		}
		told := len(i.Entries("prefix"))
		if told == 0 {
			told = len(has)
		}
		if size := messageSize(i, told); size > raSize {
			fail("the prefixes, name servers and search domains need %d bytes, and only %d fit into a message", size, raSize)
		}
		if d, interval := i.Int("default-lifetime", 3*raInterval), i.Int("interval", raInterval); i.Has("default-lifetime") && d != 0 && d < interval {
			fail("default-lifetime must be 0 or at least the interval, which is %d", interval)
		}
	}
}

// renderAdvertisements has one protocol for each interface, so that a change on one does
// not concern the others. Hosts are told when one of them ends.
func renderAdvertisements(w *writer, c *config.Node) {
	all := c.Get("protocols", advertisement).Entries("interface")
	if len(all) > 0 {
		// Each would otherwise look at all changes of the routing table.
		w.line("ipv6 table %s;", bird.EmptyTable)
	}
	for _, i := range all {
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
		// The first rule that an address is in counts, so there is one for each prefix.
		for _, prefix := range advertised(interfaces.Find(c, i.Key)) {
			if len(i.Entries("prefix")) == 0 {
				break
			}
			p := i.Entry("prefix", prefix.String())
			if p == nil {
				add("prefix %s { skip; }", prefix)
				continue
			}
			valid, preferred := lifetimes(p)
			add("prefix %s { autonomous %s; onlink %s; valid lifetime %d; preferred lifetime %d; }", p.Key, yes(!p.Has("no-autonomous")), yes(!p.Has("no-on-link")),
				valid, preferred)
		}
		if len(i.Entries("prefix")) > 0 {
			// An address is added before BIRD learns whether its prefix was selected.
			add("prefix ::/0 { skip; }")
		}
		for _, a := range i.Strs("name-server") {
			add("rdnss %s", a)
		}
		for _, d := range i.Strs("search-domain") {
			add("dnssl %q", d)
		}
		if p := i.Str("nat64-prefix"); p != "" {
			add("%s", nat64Option(netip.MustParsePrefix(p), interval))
		}
		in := instance{Instance: vrf.Instance{Name: vrf.Of(c, i.Key)}}
		w.line("protocol radv ra_%s { %s ipv6 { table %s; export none; }; interface %q {%s }; }", strings.ReplaceAll(i.Key, ".", "_"), in.vrf(), bird.EmptyTable, i.Key, b.String())
	}
}

func yes(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
