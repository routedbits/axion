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
	"github.com/routedbits/axion/internal/nat64"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/schema"
)

// Directions.
const (
	Source      = "source"
	Destination = "destination"
)

// Feature implements engine.Feature.
type Feature struct {
	// Clients, if set, lists those of NAT64, whose connections are translated as well.
	Clients func() ([]nat64.Client, error)

	table nft.Table
}

// New returns the feature for the nft program that run reaches.
func New(run nft.Run) *Feature {
	return &Feature{table: nft.Table{Run: run, Name: "inet axion_nat"}}
}

// Name implements engine.Feature.
func (*Feature) Name() string { return "nat" }

// Schema implements engine.Feature.
func (*Feature) Schema() []*schema.Node {
	leafList, leaf := schema.NewLeafList, schema.NewLeaf
	untranslated := &schema.Node{Name: "no-translation", Help: "Do not translate, and do not evaluate later rules", Kind: schema.Flag}
	rule := func(from, then []*schema.Node) []*schema.Node {
		from = append(from,
			leafList("destination-address", "Destination prefix", schema.Prefix),
			leafList("protocol", "IP protocol", schema.Enum("tcp", "udp", "sctp", "icmp", "icmpv6", "gre", "esp")),
			leafList("destination-port", "TCP or UDP destination port", schema.PortRange))
		return []*schema.Node{{Name: "rule", Help: "Rule; the first matching rule applies", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
			{Name: "from", Help: "Match conditions, all must match", Children: from},
			{Name: "then", Help: "Translation", Children: append(then, untranslated)},
		}}}
	}
	return []*schema.Node{{Name: "nat", Help: "Network address translation", Children: []*schema.Node{
		{Name: Source, Help: "Source NAT for outgoing connections", Children: rule(
			[]*schema.Node{
				leafList("out-interface", "Outgoing interface", interfaces.NameType),
				leafList("source-address", "Source prefix", schema.Prefix),
			}, []*schema.Node{
				{Name: "masquerade", Help: "Translate to the address of the outgoing interface", Kind: schema.Flag},
				leaf("address", "Translate to this address", schema.Address),
				leaf("prefix", "Translate the source prefix one-to-one to a prefix of the same length", schema.Prefix),
			})},
		{Name: Destination, Help: "Destination NAT for incoming connections (port forwarding)", Children: rule(
			[]*schema.Node{
				leafList("interface", "Incoming interface", interfaces.NameType),
				leafList("source-address", "Source prefix", schema.Prefix),
			}, []*schema.Node{
				leaf("address", "Translate to this address", schema.Address),
				leaf("port", "Translate to this port (default: unchanged)", schema.Uint(1, 65535)),
				leaf("prefix", "Translate the destination prefix one-to-one to a prefix of the same length", schema.Prefix),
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
		for _, name := range []string{"masquerade", "address", "prefix", "no-translation"} {
			if r.then.Has(name) {
				n++
			}
		}
		if n != 1 {
			fail("needs exactly one of %s in then", map[string]string{Source: "masquerade, address, prefix and no-translation", Destination: "address, prefix and no-translation"}[r.dir])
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
	for _, v := range interfaces.Segments(c) {
		if !v.Disabled {
			services["udp"] = append(services["udp"], strconv.Itoa(int(v.Port)))
		}
	}
	for _, l := range interfaces.Sessions(c) {
		if !l.Disabled && l.LocalPort != 0 {
			services["udp"] = append(services["udp"], strconv.Itoa(int(l.LocalPort)))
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
		// would fail with another one, and so would tunnels. The address says
		// less than this: whether it is local depends on the instance.
		"\tchain own {\n\t\ttype filter hook output priority filter; policy accept;\n\t\tmeta mark set meta mark or " + own + "\n\t}\n" +
		"\tchain source {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\tmeta mark and " + own + " != 0 accept\n" + chains[Source].String() + "\t}\n"
}

// own is a bit in the mark of what the router itself sends. The marks of tunnels
// may have it already, which is right: the router sends these packets.
const own = "0x40000000"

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
	case r.then.Has("no-translation"):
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
		if r.then.Has("no-translation") {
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
	// Connections that were translated, or left alone by "no-translation".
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
