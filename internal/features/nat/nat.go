// Package nat translates addresses of packets that pass through the router.
package nat

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/prefixlist"
	"github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/features/telemetry"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/vrf"
)

// Directions.
const (
	Source      = "source"
	Destination = "destination"
)

// Feature implements engine.Feature.
type Feature struct{ table nft.Table }

// New returns the feature for the nft program that run reaches.
func New(run nft.Run) *Feature {
	return &Feature{nft.Table{Run: run, Name: "inet axion_nat"}}
}

// Name implements engine.Feature.
func (*Feature) Name() string { return "nat" }

// Schema implements engine.Feature.
func (*Feature) Schema() []*schema.Node {
	leafList, leaf := schema.NewLeafList, schema.NewLeaf
	off := &schema.Node{Name: "off", Help: "Leave the address alone; later rules do not count", Kind: schema.Flag}
	rule := func(from, then []*schema.Node) []*schema.Node {
		from = append(from,
			leafList("destination-address", "Destination prefix", schema.Prefix),
			leafList("protocol", "IP protocol", schema.Enum("tcp", "udp", "sctp", "icmp", "icmpv6", "gre", "esp")),
			leafList("destination-port", "TCP or UDP destination port", schema.PortRange))
		return []*schema.Node{{Name: "rule", Help: "Ordered rules, the first that matches counts", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
			{Name: "from", Help: "Conditions, all of which must match", Children: from},
			{Name: "then", Help: "Translation", Children: append(then, off)},
		}}}
	}
	return []*schema.Node{{Name: "nat", Help: "Translation of addresses (NAT)", Children: []*schema.Node{
		{Name: Source, Help: "Change where packets seem to come from, on their way out", Children: rule(
			[]*schema.Node{
				leafList("out-interface", "Outgoing interface", interfaces.NameType),
				leafList("source-address", "Source prefix", schema.Prefix),
			}, []*schema.Node{
				{Name: "masquerade", Help: "Use the address of the outgoing interface", Kind: schema.Flag},
				leaf("address", "Use this address", schema.Address),
				leaf("prefix", "Replace the source prefix by this one of the same length, one to one", schema.Prefix),
			})},
		{Name: Destination, Help: "Change where packets go to, on their way in", Children: rule(
			[]*schema.Node{
				leafList("interface", "Incoming interface", interfaces.NameType),
				leafList("source-address", "Source prefix", schema.Prefix),
			}, []*schema.Node{
				leaf("address", "Send to this address", schema.Address),
				leaf("port", "Send to this port, default: the same", schema.Uint(1, 65535)),
				leaf("prefix", "Replace the destination prefix by this one of the same length, one to one", schema.Prefix),
			})},
	}}}
}

type rule struct {
	*config.Node
	dir        string
	from, then *config.Node
}

func rules(c *config.Node) (out []rule) {
	for _, dir := range []string{Destination, Source} {
		for _, r := range c.Get("nat", dir).Entries("rule") {
			out = append(out, rule{r, dir, r.Get("from"), r.Get("then")})
		}
	}
	return out
}

func (r rule) prefixes(name string) []netip.Prefix { return prefixlist.Parse(r.from.Strs(name)) }

// own tells whether a destination rule is about the addresses of the
// interface that packets arrive on, because it names no other.
func (r rule) own() bool { return r.dir == Destination && !r.from.Has("destination-address") }

// target is what replaces the address, if the configuration tells.
func (r rule) target() (netip.Prefix, bool) {
	if a := r.then.Str("address"); a != "" {
		addr := netip.MustParseAddr(a)
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	if p := r.then.Str("prefix"); p != "" {
		return netip.MustParsePrefix(p), true
	}
	return netip.Prefix{}, false
}

// replaced names the condition with the addresses that are translated.
func (r rule) replaced() string { return r.dir + "-address" }

// families lists the address families that a rule can match.
func (r rule) families() (out []bool) {
	target, fixed := r.target()
	for _, v4 := range []bool{true, false} {
		possible := !fixed || target.Addr().Is4() == v4
		for _, name := range []string{"source-address", "destination-address"} {
			if all := r.prefixes(name); len(all) > 0 && len(prefixlist.Family(all, v4)) == 0 {
				possible = false
			}
		}
		if possible {
			out = append(out, v4)
		}
	}
	return out
}

// Validate implements engine.Feature.
func (*Feature) Validate(c *config.Node) []error {
	var errs []error
	for _, r := range rules(c) {
		fail := func(format string, a ...any) {
			errs = append(errs, fmt.Errorf("nat "+r.dir+" rule "+r.Key+": "+format, a...))
		}
		n := 0
		for _, name := range []string{"masquerade", "address", "prefix", "off"} {
			if r.then.Has(name) {
				n++
			}
		}
		if n != 1 {
			fail("needs exactly one of %s in then", map[string]string{Source: "masquerade, address, prefix and off", Destination: "address, prefix and off"}[r.dir])
			continue
		}
		if r.from.Has("destination-port") {
			protos := r.from.Strs("protocol")
			if len(protos) == 0 || slices.ContainsFunc(protos, func(p string) bool { return p != "tcp" && p != "udp" && p != "sctp" }) {
				fail("matching ports needs protocol tcp, udp or sctp")
			}
		}
		if r.dir == Source {
			// Without these the router would also change what it carries for others.
			for _, name := range []string{"out-interface", "source-address"} {
				if !r.from.Has(name) {
					fail("from needs %s", name)
				}
			}
		} else {
			if r.own() && (!r.from.Has("interface") || !r.from.Has("destination-port")) {
				fail("from needs destination-address, or interface and destination-port")
			}
			if r.then.Has("port") && (!r.then.Has("address") || !r.from.Has("destination-port")) {
				fail("port needs an address, and a destination-port in from")
			}
			if r.own() {
				for _, p := range taken(c, r.from) {
					fail("port %s is used by the router itself; name a destination-address if you want it for another address", p)
				}
			}
		}
		if p := r.then.Str("prefix"); p != "" {
			to := netip.MustParsePrefix(p)
			if from := r.prefixes(r.replaced()); len(from) != 1 || from[0].Bits() != to.Bits() || from[0].Addr().Is4() != to.Addr().Is4() {
				fail("prefix %s needs exactly one %s of the same length in from", to, r.replaced())
			}
		}
		if len(r.families()) == 0 {
			fail("mixes IPv4 and IPv6, and never matches")
		}
	}
	return errs
}

// taken returns the ports of the router that a rule would take away from it.
func taken(c, from *config.Node) (out []string) {
	services := map[string][]string{"tcp": append([]string{"179"}, append(system.Ports(c), telemetry.Ports(c)...)...)}
	for _, w := range c.Entries("interfaces") {
		if p := w.Get("wireguard").Str("listen-port"); p != "" {
			services["udp"] = append(services["udp"], p)
		}
	}
	for _, proto := range from.Strs("protocol") {
		for _, s := range services[proto] {
			port, _ := strconv.Atoi(s)
			if slices.ContainsFunc(from.Strs("destination-port"), func(r string) bool {
				lo, hi, isRange := strings.Cut(r, "-")
				if !isRange {
					hi = lo
				}
				l, _ := strconv.Atoi(lo) // validated by the schema
				h, _ := strconv.Atoi(hi)
				return l <= port && port <= h
			}) {
				out = append(out, s)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Check implements engine.Feature.
func (f *Feature) Check(ctx context.Context, c *config.Node) error {
	return f.table.Check(ctx, Render(c))
}

// Apply implements engine.Feature.
func (f *Feature) Apply(ctx context.Context, c *config.Node) error {
	return f.table.Load(ctx, Render(c))
}

func ip(v4 bool) string {
	if v4 {
		return "ip"
	}
	return "ip6"
}

func protocol(v4 bool) string {
	if v4 {
		return "ipv4"
	}
	return "ipv6"
}

// Render writes the content of the table.
func Render(c *config.Node) string {
	all := rules(c)
	if len(all) == 0 {
		return ""
	}
	var counters strings.Builder
	chains := map[string]*strings.Builder{Source: {}, Destination: {}}
	for _, r := range all {
		fmt.Fprintf(&counters, "\tcounter %s/%s { }\n", r.dir, r.Key)
		for _, v4 := range r.families() {
			fmt.Fprintf(chains[r.dir], "\t\t%s\n", r.render(v4))
		}
	}
	return counters.String() +
		"\tchain destination {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n" + chains[Destination].String() + "\t}\n" +
		// The router knows which address to use for itself. BGP sessions
		// would fail with another one.
		"\tchain source {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\tfib saddr type local accept\n" + tunnels(c) + chains[Source].String() + "\t}\n"
}

// tunnels leaves the packets that carry tunnels alone. The kernel does not see
// that an address in a routing instance is local.
func tunnels(c *config.Node) string {
	var marks []string
	for _, o := range interfaces.Outers(c) {
		if o.Mark() != 0 {
			marks = append(marks, fmt.Sprintf("%#x", o.Mark()))
		}
	}
	out := ""
	if len(marks) > 0 {
		out = "\t\tmeta mark " + nft.Set(marks) + " accept\n"
	}
	for _, t := range interfaces.Carriers(c) {
		family := map[bool]string{true: "ip", false: "ip6"}[t.Remote.Is4()]
		from := []string{family + " saddr " + t.Local.String()}
		if !t.Local.IsValid() {
			// The route decides: either the address of the interface that the
			// packets leave by, or the one that is configured for all routes.
			from[0] = "fib saddr . oif type local"
			for _, i := range vrf.All(c) {
				for _, a := range i.Node.Get("routing-options", "forwarding-table").Strs("source-address") {
					if i.Name == t.Instance && netip.MustParseAddr(a).Is4() == t.Remote.Is4() {
						from = append(from, family+" saddr "+a)
					}
				}
			}
		}
		for _, f := range from {
			out += fmt.Sprintf("\t\tmeta l4proto { gre, 4, 41 } %s %s daddr %s accept\n", f, family, t.Remote)
		}
	}
	return out
}

func (r rule) render(v4 bool) string {
	var out []string
	add := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	// Unlike filters, this sees packets of an instance with their real
	// interface: the first look at a connection decides.
	if v := r.from.Strs("interface"); len(v) > 0 {
		add("iifname %s", nft.Set(v))
	}
	if v := r.from.Strs("out-interface"); len(v) > 0 {
		add("oifname %s", nft.Set(v))
	}
	add("meta nfproto %s", protocol(v4))
	for _, a := range [][2]string{{"saddr", "source-address"}, {"daddr", "destination-address"}} {
		if nets := prefixlist.Family(r.prefixes(a[1]), v4); len(nets) > 0 && nets[0].Bits() > 0 {
			add("%s %s %s", ip(v4), a[0], nft.Prefixes(nets))
		}
	}
	if r.own() {
		add("fib daddr . iif type local") // not what passes through
	}
	if v := r.from.Strs("protocol"); len(v) > 0 {
		add("meta l4proto %s", nft.Set(v))
	}
	if v := r.from.Strs("destination-port"); len(v) > 0 {
		add("th dport %s", nft.Ports(v))
	}
	add("counter name %s/%s", r.dir, r.Key)
	verb, field := "snat", "saddr"
	if r.dir == Destination {
		verb, field = "dnat", "daddr"
	}
	switch to, _ := r.target(); {
	case r.then.Has("off"):
		add("accept")
	case r.then.Has("masquerade"):
		add("masquerade")
	case r.then.Has("prefix"):
		add("%s %s prefix to %s %s map { %s : %s }", verb, ip(v4), ip(v4), field, r.prefixes(r.replaced())[0], to)
	case r.then.Has("port"):
		add("%s %s to %s", verb, ip(v4), netip.AddrPortFrom(to.Addr(), uint16(r.then.Int("port", 0))))
	default:
		add("%s %s to %s", verb, ip(v4), to.Addr())
	}
	return strings.Join(out, " ")
}

// Tracked returns conditions, in the language of nftables, for all packets
// that the kernel must remember to translate them and the answers. Packets to
// addresses of the router itself are not included.
func Tracked(c *config.Node) (out []string) {
	var from, to []netip.Prefix
	for _, r := range rules(c) {
		if r.then.Has("off") {
			continue
		}
		target, fixed := r.target()
		if r.dir == Source {
			from = append(from, r.prefixes("source-address")...)
			if fixed {
				to = append(to, target) // answers
			}
			continue
		}
		to = append(to, r.prefixes("destination-address")...)
		if fixed {
			from = append(from, target) // answers
		}
	}
	for _, v4 := range []bool{true, false} {
		for _, d := range []struct {
			field string
			nets  []netip.Prefix
		}{{"saddr", from}, {"daddr", to}} {
			switch nets := prefixlist.Family(d.nets, v4); {
			case len(nets) == 0:
			case nets[0].Bits() == 0: // everything
				out = append(out, "meta nfproto "+protocol(v4))
			default:
				out = append(out, fmt.Sprintf("%s %s %s", ip(v4), d.field, nft.Prefixes(nets)))
			}
		}
	}
	return out
}

// Rule is the state of a rule.
type Rule struct {
	Direction string `json:"direction"`
	Name      string `json:"name"`
	// Connections that were translated, or left alone by "off".
	Connections uint64 `json:"connections"`
}

// Rules reads the state of all rules.
func (f *Feature) Rules(ctx context.Context) ([]Rule, error) {
	l, err := f.table.Counters(ctx)
	if err != nil {
		return nil, err
	}
	out := []Rule{}
	for _, c := range l {
		if dir, name, ok := strings.Cut(c.Name, "/"); ok {
			out = append(out, Rule{dir, name, c.Packets}) // only the first packet of a connection gets here
		}
	}
	return out, nil
}
