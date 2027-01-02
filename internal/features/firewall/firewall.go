// Package firewall translates the filters of the configuration to an nftables ruleset.
package firewall

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/prefixlist"
	"github.com/routedbits/axion/internal/features/speedtest"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/schema"
	speedserver "github.com/routedbits/axion/internal/speedtest"
	"github.com/routedbits/axion/internal/vrf"
)

// Feature implements engine.Feature.
type Feature struct {
	Container bool // the kernel belongs to somebody else

	table   nft.Table
	bridges nft.Table // what passes between the members of a bridge
	arp     nft.Table

	// HoldSpeedTest stops the server for speed tests if it works in another way. It must not
	// run without the rules for it.
	HoldSpeedTest func(*speedserver.ServerOptions)

	mu      sync.Mutex
	filters []Filter // as loaded, without the counters
	speed   *speedserver.ServerOptions
}

// New returns the feature for the nft program that run reaches.
func New(run nft.Run) *Feature {
	return &Feature{table: nft.Table{Run: run, Name: "inet axion"}, bridges: nft.Table{Run: run, Name: "bridge axion"}, arp: nft.Table{Run: run, Name: "arp axion", Keep: true}}
}

// Name implements engine.Feature.
func (*Feature) Name() string { return "firewall" }

var hooks = []string{"input", "forward", "output"}

// Schema implements engine.Feature.
func (*Feature) Schema() []*schema.Node {
	leafList, flag := schema.NewLeafList, schema.NewFlag
	plist := func(name, help string) *schema.Node {
		return &schema.Node{Name: name, Help: help, Kind: schema.LeafList, Type: schema.Name, Ref: prefixlist.Ref}
	}
	hook := func(name, help string) *schema.Node {
		return &schema.Node{Name: name, Help: help, Kind: schema.Leaf, Type: schema.Name, Ref: []string{"firewall", "filter"}}
	}
	return []*schema.Node{{Name: "firewall", Help: "Firewall filters, control plane protection, and source address validation", Children: []*schema.Node{
		hook("input", "Filter for packets to this router"),
		hook("forward", "Filter for transit packets"),
		hook("output", "Filter for packets from this router"),
		leafList("clamp-mss", "Limit the TCP MSS to the path MTU, for connections through these interfaces in both directions", interfaces.NameType),
		controlPlaneSchema(),
		sourceCheckSchema(),
		{Name: "filter", Help: "Firewall filter, an ordered list of terms", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
			{Name: "default-action", Help: "Action for packets that no term decides (default: discard)", Kind: schema.Leaf, Type: schema.Enum("accept", "discard", "reject")},
			{Name: "term", Help: "Rule", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
				{Name: "from", Help: "Match conditions, all must match", Children: []*schema.Node{
					{Name: "family", Help: "Address family", Kind: schema.Leaf, Type: schema.Enum("inet", "inet6")},
					leafList("interface", "Incoming interface", interfaces.NameType),
					leafList("out-interface", "Outgoing interface", interfaces.NameType),
					leafList("source-address", "Source prefix", schema.Prefix),
					plist("source-prefix-list", "Source prefix list"),
					leafList("destination-address", "Destination prefix", schema.Prefix),
					plist("destination-prefix-list", "Destination prefix list"),
					leafList("protocol", "IP protocol", schema.Enum("tcp", "udp", "icmp", "icmpv6", "gre", "ipip", "ipv6", "l2tp", "esp", "ah", "sctp")),
					leafList("source-port", "TCP or UDP source port", schema.PortRange),
					leafList("destination-port", "TCP or UDP destination port", schema.PortRange),
					leafList("dscp", "DSCP value", DSCP),
					leafList("state", "Connection state", schema.Enum("new", "established", "related", "invalid")),
					{Name: "limit", Help: "Maximum number of matching packets per second", Kind: schema.Leaf, Type: schema.Uint(1, 10000000)},
				}},
				{Name: "then", Help: "Actions", Children: []*schema.Node{
					flag("next-term", "Count the packet and continue with the next term"),
					flag("log", "Log matching packets"),
					{Name: "dscp", Help: "Set the DSCP value, cs0 removes the marking", Kind: schema.Leaf, Type: DSCP},
					{Name: "maximum-rate", Help: "Drop packets above this rate, for all packets of the term together", Kind: schema.Leaf, Type: schema.Bandwidth},
					flag("accept", "Accept the packet"),
					flag("discard", "Drop the packet silently"),
					flag("reject", "Drop the packet and send an error to the sender"),
				}},
			}},
		}},
	}}}
}

// Validate implements engine.Feature.
func (*Feature) Validate(c *config.Node) []error {
	errs := validateSourceCheck(c)
	for _, f := range c.Get("firewall").Entries("filter") {
		if f.Key == ControlPlane || f.Key == SourceCheck || f.Key == SpeedTest {
			errs = append(errs, fmt.Errorf("firewall filter %s: this name is reserved", f.Key))
		}
		for _, t := range f.Entries("term") {
			fail := func(msg string) { errs = append(errs, fmt.Errorf("firewall filter %s term %s: %s", f.Key, t.Key, msg)) }
			from, then := t.Get("from"), t.Get("then")
			switch {
			case then == nil:
				fail("has no action")
			case count(then, "accept", "discard", "reject", "next-term") > 1:
				fail("accept, discard, reject and next-term exclude each other")
			case then.Has("dscp") && count(then, "discard", "reject") > 0:
				fail("dscp has no effect on packets that are dropped")
			case then.Has("maximum-rate") && count(then, "discard", "reject") > 0:
				fail("maximum-rate has no effect if all packets are dropped")
			case then.Has("maximum-rate") && from.Has("limit"):
				fail("limit and maximum-rate exclude each other")
			case maximumRate(t) > 100e9: // the kernel overflows soon after
				fail("maximum-rate can be up to 100g")
			}
			if count(from, "source-port", "destination-port") > 0 {
				protos := from.Strs("protocol")
				if len(protos) == 0 || slices.ContainsFunc(protos, func(p string) bool { return p != "tcp" && p != "udp" && p != "sctp" }) {
					fail("matching ports needs protocol tcp, udp or sctp")
				}
			}
			if f.Key == c.Get("firewall").Str("input") && from.Has("out-interface") {
				fail("out-interface is never known in an input filter")
			}
			if fw := c.Get("firewall"); then.Has("dscp") && f.Key == fw.Str("input") && f.Key != fw.Str("forward") && f.Key != fw.Str("output") {
				fail("dscp has no effect in an input filter, the packets stay here")
			}
			if f.Key == c.Get("firewall").Str("output") && from.Has("interface") {
				fail("interface is never known in an output filter")
			}
		}
	}
	return errs
}

func count(n *config.Node, names ...string) int {
	c := 0
	for _, name := range names {
		if n.Has(name) {
			c++
		}
	}
	return c
}

// Check implements engine.Feature.
func (f *Feature) Check(ctx context.Context, c *config.Node) error {
	if text := renderBridges(c); text != "" {
		if err := f.bridges.Check(ctx, text); err != nil {
			return explainBridges(err)
		}
	}
	return errors.Join(f.checkARP(ctx, c), f.table.Check(ctx, Render(c)))
}

// Apply implements engine.Feature.
func (f *Feature) Apply(ctx context.Context, c *config.Node) error {
	arp, errARP := f.applyARP(ctx, c)
	text, filters := render(c)
	if i := slices.IndexFunc(filters, func(x Filter) bool { return x.Name == ControlPlane }); i >= 0 && arp {
		filters[i].Terms = append(filters[i].Terms, Term{Name: arpTerm, Action: "discard", Limit: arpRate},
			Term{Name: queryTerm, Action: "discard", Limit: c.Get("firewall", ControlPlane).Int("arp-query-rate", queryRate)})
	}
	speed := speedtest.Options(c)
	f.mu.Lock()
	f.speed = nil // nobody knows what is loaded if this fails
	f.mu.Unlock()
	if f.HoldSpeedTest != nil {
		f.HoldSpeedTest(speed)
	}
	err := f.table.Load(ctx, text)
	if err == nil {
		f.mu.Lock()
		f.filters, f.speed = filters, speed
		f.mu.Unlock()
	}
	return errors.Join(err, errARP, f.applyBridges(ctx, c))
}

// Protects tells whether the rules for this server for speed tests are loaded.
func (f *Feature) Protects(o *speedserver.ServerOptions) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return reflect.DeepEqual(f.speed, o)
}

// Render writes the content of the table.
func Render(c *config.Node) string {
	text, _ := render(c)
	return text
}

func render(c *config.Node) (string, []Filter) {
	var b strings.Builder
	var filters []Filter
	fw := c.Get("firewall")
	var chains strings.Builder
	renderOuterDevices(&chains, c)
	if terms := renderSourceCheck(&b, &chains, c); len(terms) > 0 {
		filters = append(filters, Filter{Name: SourceCheck, Terms: terms})
	}
	if terms := renderSpeedServer(&b, &chains, c); len(terms) > 0 {
		filters = append(filters, Filter{Name: SpeedTest, Terms: terms})
	}
	if terms := renderControlPlane(&b, &chains, c); len(terms) > 0 {
		filters = append(filters, Filter{Name: ControlPlane, Terms: terms})
	}
	renderForwarding(&chains, c)
	renderTunnels(&chains, c)
	renderMembers(&chains, c)
	for _, f := range fw.Entries("filter") {
		var terms []Term
		fmt.Fprintf(&chains, "\tchain f_%s {\n", f.Key)
		for _, t := range f.Entries("term") {
			fmt.Fprintf(&b, "\tcounter %s { }\n", counterName(f.Key, t.Key))
			if n := t.Get("from").Int("limit", 0); n > 0 {
				fmt.Fprintf(&b, "\tlimit %s { rate %d/second burst %d packets; }\n", limitName(f.Key, t.Key), n, n)
			}
			rate := maximumRate(t)
			if rate > 0 {
				fmt.Fprintf(&b, "\tlimit %s { rate over %d bytes/second burst %d bytes; }\n\tcounter %s { }\n", limitName(f.Key, t.Key), rate/8, burst, excessName(f.Key, t.Key))
			}
			terms = append(terms, Term{Name: t.Key, Action: action(t.Get("then")), Log: t.Get("then").Has("log"), Limit: t.Get("from").Int("limit", 0), MaximumRate: rate})
			for _, r := range rules(c, f.Key, t) {
				fmt.Fprintf(&chains, "\t\t%s\n", r)
			}
		}
		def := cmp.Or(f.Str("default-action"), "discard")
		fmt.Fprintf(&b, "\tcounter %s { }\n", counterName(f.Key, ""))
		fmt.Fprintf(&chains, "\t\tcounter name %s %s\n\t}\n", counterName(f.Key, ""), verdict[def])
		filter := Filter{Name: f.Key, Terms: append(terms, Term{Name: DefaultTerm, Action: def})}
		for _, h := range hooks {
			if fw.Str(h) == f.Key {
				filter.Places = append(filter.Places, h)
			}
		}
		filters = append(filters, filter)
	}
	b.WriteString(chains.String())
	for _, h := range hooks {
		name := fw.Str(h)
		if name == "" {
			continue
		}
		dir := map[string]string{"input": "iif lo accept", "output": "oif lo accept\n\t\toifname \"" + vrf.Pattern + "\" accept"}[h] // packets come again with the real interface
		fmt.Fprintf(&b, "\tchain %s {\n\t\ttype filter hook %s priority filter; policy accept;\n", h, h)
		if dir != "" {
			// Without neighbor discovery IPv6 is dead, and it is too easy to forget. Hosts also
			// ask for a router, and this one answers if it is told to.
			router := map[string]string{"input": "nd-router-solicit", "output": "nd-router-advert"}[h]
			fmt.Fprintf(&b, "\t\t%s\n\t\ticmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, %s } ip6 hoplimit 255 accept\n", dir, router)
		}
		fmt.Fprintf(&b, "\t\tjump f_%s\n\t}\n", name)
		if h == "output" && marks(fw.Entry("filter", name)) {
			b.WriteString(routingTraffic)
		}
	}
	return b.String(), filters
}

// renderOuterDevices drops packets that have only the outer one of two tags. They arrive on a
// device that is in no configuration, so no rule for an interface matches them. This comes
// before fragments are put together (-400), or one of them could slip into a packet of the unit.
func renderOuterDevices(chains *strings.Builder, root *config.Node) {
	var names []string
	for _, n := range interfaces.OuterDevices(root) {
		names = append(names, strconv.Quote(n))
	}
	if len(names) > 0 {
		fmt.Fprintf(chains, "\tchain outer_devices {\n\t\ttype filter hook prerouting priority -450; policy accept;\n\t\tiifname %s drop\n\t}\n", nft.Set(names))
	}
}

// action is what a term decides, NextTerm if nothing.
func action(then *config.Node) string {
	for _, a := range []string{"accept", "discard", "reject"} {
		if then.Has(a) {
			return a
		}
	}
	return NextTerm
}

var verdict = map[string]string{"accept": "accept", "discard": "drop", "reject": "reject"}

// counterName is that of a term, or of the default action without one.
func counterName(filter, term string) string { return "c_" + filter + "/" + term }

// excessName is the counter of what exceeds the rate of a term.
func excessName(filter, term string) string { return "x_" + filter + "/" + term }

func limitName(filter, term string) string { return "l_" + filter + "/" + term }

// maximumRate is in bits per second, or 0.
func maximumRate(t *config.Node) uint64 {
	n, _ := schema.BitsPerSecond(t.Get("then").Str("maximum-rate")) // the schema has checked it
	return n
}

// burst is how many bytes may come at once, in addition to what the rate allows in a second,
// which the kernel always adds. Cards join packets to up to 64 KiB. They have to fit, however
// low the rate is.
const burst = 128 << 10

// rules translates a term. It takes one rule per address family if the term
// matches addresses, and none if it can never match. What exceeds the rate of the term
// is dropped by rules before these.
func rules(root *config.Node, filter string, t *config.Node) []string {
	from, then := t.Get("from"), t.Get("then")
	var common []string
	match := func(expr, name string) {
		if v := from.Strs(name); len(v) > 0 {
			common = append(common, expr+" "+nft.Set(v))
		}
	}
	match("oifname", "out-interface")
	if v := from.Strs("protocol"); len(v) > 0 {
		names := slices.Clone(v)
		for i, name := range names {
			// IPv4 and IPv6 inside of another packet, which nft calls otherwise.
			names[i] = cmp.Or(map[string]string{"ipip": "4", "ipv6": "41", "l2tp": "115"}[name], name)
		}
		common = append(common, "meta l4proto "+nft.Set(names))
	}
	for _, p := range []struct{ expr, name string }{{"th sport", "source-port"}, {"th dport", "destination-port"}} {
		if v := from.Strs(p.name); len(v) > 0 {
			common = append(common, p.expr+" "+nft.Ports(v))
		}
	}
	match("ct state", "state")
	if v := from.Strs("dscp"); len(v) > 0 {
		common = append(common, dscpField+" "+nft.Set(Codes(v)))
	}
	var out []string
	if then.Has("maximum-rate") {
		out = matching(root, from, strings.Join(append(slices.Clone(common), "limit name "+limitName(filter, t.Key), "counter name "+excessName(filter, t.Key), "drop"), " "))
	}
	if n := from.Int("limit", 0); n > 0 {
		common = append(common, "limit name "+limitName(filter, t.Key)) // together for all rules of the term
	}
	common = append(common, "counter name "+counterName(filter, t.Key))
	if then.Has("log") {
		prefix := filter + "/" + t.Key
		common = append(common, fmt.Sprintf("log prefix %q", logs.FirewallPrefix+prefix[:min(len(prefix), 100)]+": "))
	}
	if v := then.Str("dscp"); v != "" {
		common = append(common, dscpField+" set "+Codes([]string{v})[0])
	}
	if v := verdict[action(then)]; v != "" {
		common = append(common, v)
	}
	return append(out, matching(root, from, strings.Join(common, " "))...)
}

// matching adds the conditions that may need several rules.
func matching(root, from *config.Node, tail string) []string {
	if !from.Has("interface") {
		return addressRules(root, from, tail)
	}
	var out []string
	for _, match := range incoming(root, from.Strs("interface")) {
		out = append(out, addressRules(root, from, match+" "+tail)...)
	}
	return out
}

// incoming matches packets that arrived on one of the interfaces, for the
// hooks behind the routing decision. Those of an instance seem to come from
// its device there. The real interface is known as well, but under another name.
func incoming(root *config.Node, names []string) (out []string) {
	var plain, enslaved []string
	for _, name := range names {
		if vrf.Of(root, name) == "" {
			plain = append(plain, name)
		} else {
			enslaved = append(enslaved, name)
		}
	}
	if len(plain) > 0 {
		out = append(out, "iifname "+nft.Set(plain))
	}
	if len(enslaved) > 0 {
		out = append(out, "meta sdifname "+nft.Set(enslaved))
	}
	return out
}

// addressRules adds the conditions that differ between address families.
func addressRules(root, from *config.Node, tail string) []string {

	family := from.Str("family")
	addrs := []struct{ dir, addr, list string }{
		{"saddr", "source-address", "source-prefix-list"},
		{"daddr", "destination-address", "destination-prefix-list"},
	}
	if count(from, "source-address", "source-prefix-list", "destination-address", "destination-prefix-list") == 0 {
		if family != "" {
			return []string{familyMatch(family == "inet") + " " + inFamily(tail, family == "inet")}
		}
		if strings.Contains(tail, dscpField) { // both families have it, but in another place
			return []string{familyMatch(true) + " " + inFamily(tail, true), familyMatch(false) + " " + inFamily(tail, false)}
		}
		return []string{tail}
	}
	var out []string
	for _, v4 := range []bool{true, false} {
		if family != "" && (family == "inet") != v4 {
			continue
		}
		rule, possible := []string{familyMatch(v4)}, true
		for _, a := range addrs {
			if count(from, a.addr, a.list) == 0 {
				continue
			}
			all := append(prefixlist.Parse(from.Strs(a.addr)), prefixlist.Lookup(root, from.Strs(a.list))...)
			nets := prefixlist.Family(all, v4)
			switch {
			case len(nets) == 0:
				possible = false
			case nets[0].Bits() > 0: // a default route matches everything
				rule = append(rule, map[bool]string{true: "ip ", false: "ip6 "}[v4]+a.dir+" "+nft.Prefixes(nets))
			}
		}
		if possible {
			out = append(out, strings.Join(append(rule, inFamily(tail, v4)), " "))
		}
	}
	return out
}

func familyMatch(v4 bool) string {
	if v4 {
		return "meta nfproto ipv4"
	}
	return "meta nfproto ipv6"
}

// NextTerm is the action of terms that decide nothing.
const NextTerm = "next-term"

// DefaultTerm stands for the default action. No term can have this name.
const DefaultTerm = "(default)"

// Filter is a filter and what it has done since the firewall was changed.
type Filter struct {
	Name string `json:"name"`
	// Places are where it is used: input, forward or output. The check of source
	// addresses and the control plane protection have none; they come before.
	Places []string `json:"places,omitempty"`
	Terms  []Term   `json:"terms"` // in their order, the last is the default action
}

// Term is a rule of a filter.
type Term struct {
	Name   string `json:"name"`
	Action string `json:"action"` // accept, discard, reject or next-term
	Log    bool   `json:"log,omitempty"`
	// Limit is the highest number of packets per second that the term matches;
	// in the control plane protection the number that it lets pass.
	Limit     int    `json:"limit,omitempty"`
	PerSource bool   `json:"per_source,omitempty"` // Limit is
	Packets   uint64 `json:"packets"`
	Bytes     uint64 `json:"bytes"`
	// MaximumRate is in bits per second. What exceeds it is dropped, and not in Packets and Bytes.
	MaximumRate   uint64 `json:"maximum_rate,omitempty"`
	ExcessPackets uint64 `json:"excess_packets"`
	ExcessBytes   uint64 `json:"excess_bytes"`
}

// Rules implements api.Firewall.
func (f *Feature) Rules(ctx context.Context) (string, error) {
	out, err := f.table.List(ctx)
	for _, t := range []*nft.Table{&f.bridges, &f.arp} {
		if err != nil || !t.Loaded() {
			continue
		}
		var more string
		more, err = t.List(ctx)
		out += more
	}
	return out, err
}

// Filters lists what is in use now, with the counters.
func (f *Feature) Filters(ctx context.Context) ([]Filter, error) {
	l, err := f.table.Counters(ctx) // also those for ARP, in the table of the same name
	if err != nil {
		return nil, err
	}
	counters := make(map[string]nft.Counter, len(l))
	for _, c := range l {
		counters[c.Name] = c
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Filter, len(f.filters))
	for i, x := range f.filters {
		x.Terms = slices.Clone(x.Terms)
		for j := range x.Terms {
			t := &x.Terms[j]
			name := t.Name
			if name == DefaultTerm {
				name = ""
			}
			c := counters[counterName(x.Name, name)]
			t.Packets, t.Bytes = c.Packets, c.Bytes
			if t.MaximumRate > 0 {
				x := counters[excessName(x.Name, name)]
				t.ExcessPackets, t.ExcessBytes = x.Packets, x.Bytes
			}
		}
		out[i] = x
	}
	return out, nil
}
