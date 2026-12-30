// Package firewall translates the filters of the configuration to an nftables ruleset.
package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"

	"github.com/jvoss/axion/internal/config"
	"github.com/jvoss/axion/internal/features/interfaces"
	"github.com/jvoss/axion/internal/features/prefixlist"
	"github.com/jvoss/axion/internal/logs"
	"github.com/jvoss/axion/internal/schema"
	"github.com/jvoss/axion/internal/vrf"
)

// NFT runs the nft program.
type NFT func(ctx context.Context, stdin string, args ...string) ([]byte, error)

// Exec is the NFT for the running system.
func Exec(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "nft", args...)
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// Feature implements engine.Feature.
type Feature struct {
	Run NFT
	// active is the loaded ruleset. Loading resets counters, so an unchanged
	// ruleset is left alone. It is only touched by the engine, which
	// serializes calls.
	active string
}

// Name implements engine.Feature.
func (*Feature) Name() string { return "firewall" }

var hooks = []string{"input", "forward", "output"}

// Schema implements engine.Feature.
func (*Feature) Schema() []*schema.Node {
	list := func(name, help string, t schema.Type) *schema.Node {
		return &schema.Node{Name: name, Help: help, Kind: schema.LeafList, Type: t}
	}
	flag := func(name, help string) *schema.Node {
		return &schema.Node{Name: name, Help: help, Kind: schema.Flag}
	}
	plist := func(name, help string) *schema.Node {
		return &schema.Node{Name: name, Help: help, Kind: schema.LeafList, Type: schema.Name, Ref: prefixlist.Ref}
	}
	hook := func(name, help string) *schema.Node {
		return &schema.Node{Name: name, Help: help, Kind: schema.Leaf, Type: schema.Name, Ref: []string{"firewall", "filter"}}
	}
	return []*schema.Node{{Name: "firewall", Help: "Packet filters", Children: []*schema.Node{
		hook("input", "Filter for packets addressed to this router"),
		hook("forward", "Filter for packets passing through this router"),
		hook("output", "Filter for packets sent by this router"),
		list("clamp-mss", "Limit TCP segments to the MTU of the path through these interfaces, for tunnels", interfaces.NameType),
		controlPlaneSchema(),
		{Name: "filter", Help: "Ordered list of terms", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
			{Name: "default-action", Help: "For packets no term decides on (default: discard)", Kind: schema.Leaf, Type: schema.Enum("accept", "discard", "reject")},
			{Name: "term", Help: "Rule", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
				{Name: "from", Help: "Conditions, all of which must match", Children: []*schema.Node{
					{Name: "family", Help: "Address family", Kind: schema.Leaf, Type: schema.Enum("inet", "inet6")},
					list("interface", "Incoming interface", interfaces.NameType),
					list("out-interface", "Outgoing interface", interfaces.NameType),
					list("source-address", "Source prefix", schema.Prefix),
					plist("source-prefix-list", "Source prefix list"),
					list("destination-address", "Destination prefix", schema.Prefix),
					plist("destination-prefix-list", "Destination prefix list"),
					list("protocol", "IP protocol", schema.Enum("tcp", "udp", "icmp", "icmpv6", "gre", "esp", "ah", "sctp")),
					list("source-port", "TCP or UDP source port", schema.PortRange),
					list("destination-port", "TCP or UDP destination port", schema.PortRange),
					list("state", "Connection state", schema.Enum("new", "established", "related", "invalid")),
					{Name: "limit", Help: "Match at most this many packets per second", Kind: schema.Leaf, Type: schema.Uint(1, 10000000)},
				}},
				{Name: "then", Help: "Actions", Children: []*schema.Node{
					flag("count", "Count matching packets"),
					flag("log", "Log matching packets"),
					flag("accept", "Let the packet pass"),
					flag("discard", "Drop the packet silently"),
					flag("reject", "Drop the packet and tell the sender"),
				}},
			}},
		}},
	}}}
}

// Validate implements engine.Feature.
func (*Feature) Validate(c *config.Node) []error {
	var errs []error
	for _, f := range c.Get("firewall").Entries("filter") {
		if f.Key == ControlPlane {
			errs = append(errs, fmt.Errorf("firewall filter %s: this name is reserved", f.Key))
		}
		for _, t := range f.Entries("term") {
			fail := func(msg string) { errs = append(errs, fmt.Errorf("firewall filter %s term %s: %s", f.Key, t.Key, msg)) }
			from, then := t.Get("from"), t.Get("then")
			if then == nil {
				fail("has no action")
			} else if n := count(then, "accept", "discard", "reject"); n > 1 {
				fail("accept, discard and reject exclude each other")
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
	_, err := f.Run(ctx, Render(c), "-c", "-f", "-")
	return err
}

// Apply implements engine.Feature.
func (f *Feature) Apply(ctx context.Context, c *config.Node) error {
	rules := Render(c)
	if rules == f.active {
		return nil
	}
	f.active = "" // unknown, should loading fail
	if _, err := f.Run(ctx, rules, "-f", "-"); err != nil {
		return err
	}
	f.active = rules
	return nil
}

const table = "inet axion"

// Render writes the complete ruleset as one transaction.
func Render(c *config.Node) string {
	var b strings.Builder
	// Declaring the table first makes the delete succeed on a fresh system.
	fmt.Fprintf(&b, "table %s\ndelete table %s\n", table, table)
	fw := c.Get("firewall")
	fmt.Fprintf(&b, "table %s {\n", table)
	var chains strings.Builder
	renderControlPlane(&b, &chains, c)
	renderForwarding(&chains, c)
	for _, f := range fw.Entries("filter") {
		fmt.Fprintf(&chains, "\tchain f_%s {\n", f.Key)
		for _, t := range f.Entries("term") {
			if t.Get("then").Has("count") {
				fmt.Fprintf(&b, "\tcounter %s { }\n", counterName(f.Key, t.Key))
			}
			for _, r := range rules(c, f.Key, t) {
				fmt.Fprintf(&chains, "\t\t%s\n", r)
			}
		}
		action := f.Str("default-action")
		if action == "" {
			action = "discard"
		}
		fmt.Fprintf(&chains, "\t\t%s\n\t}\n", verdict[action])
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
			// Without neighbor discovery IPv6 is dead, and it is too easy to forget.
			fmt.Fprintf(&b, "\t\t%s\n\t\ticmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept\n", dir)
		}
		fmt.Fprintf(&b, "\t\tjump f_%s\n\t}\n", name)
	}
	b.WriteString("}\n")
	return b.String()
}

var verdict = map[string]string{"accept": "accept", "discard": "drop", "reject": "reject"}

func counterName(filter, term string) string { return "c_" + filter + "/" + term }

// rules translates a term. It takes one rule per address family if the term
// matches addresses, and none if it can never match.
func rules(root *config.Node, filter string, t *config.Node) []string {
	from, then := t.Get("from"), t.Get("then")
	var common []string
	match := func(expr, name string) {
		if v := from.Strs(name); len(v) > 0 {
			common = append(common, expr+" "+set(v))
		}
	}
	match("oifname", "out-interface")
	match("meta l4proto", "protocol")
	for _, p := range []struct{ expr, name string }{{"th sport", "source-port"}, {"th dport", "destination-port"}} {
		if v := from.Strs(p.name); len(v) > 0 {
			common = append(common, p.expr+" "+set(mergePorts(v)))
		}
	}
	match("ct state", "state")
	if n := from.Int("limit", 0); n > 0 {
		common = append(common, fmt.Sprintf("limit rate %d/second burst %d packets", n, n))
	}
	if then.Has("count") {
		common = append(common, "counter name "+counterName(filter, t.Key))
	}
	if then.Has("log") {
		prefix := filter + "/" + t.Key
		common = append(common, fmt.Sprintf("log prefix %q", logs.FirewallPrefix+prefix[:min(len(prefix), 100)]+": "))
	}
	for _, a := range []string{"accept", "discard", "reject"} {
		if then.Has(a) {
			common = append(common, verdict[a])
		}
	}
	tail := strings.Join(common, " ")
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
		out = append(out, "iifname "+set(plain))
	}
	if len(enslaved) > 0 {
		out = append(out, "meta sdifname "+set(enslaved))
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
			tail = familyMatch(family == "inet") + " " + tail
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
				rule = append(rule, map[bool]string{true: "ip ", false: "ip6 "}[v4]+a.dir+" "+set(prefixStrings(nets)))
			}
		}
		if possible {
			out = append(out, strings.Join(append(rule, tail), " "))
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

func set(v []string) string { return "{ " + strings.Join(v, ", ") + " }" }

func prefixStrings(in []netip.Prefix) []string {
	out := make([]string, len(in))
	for i, p := range in {
		out[i] = p.String()
	}
	return out
}

// mergePorts joins overlapping ranges, which nft refuses in a set.
func mergePorts(in []string) []string {
	type span struct{ lo, hi int }
	spans := make([]span, 0, len(in))
	for _, s := range in {
		lo, hi, isRange := strings.Cut(s, "-")
		l, _ := strconv.Atoi(lo) // validated by the schema
		h := l
		if isRange {
			h, _ = strconv.Atoi(hi)
		}
		spans = append(spans, span{l, h})
	}
	slices.SortFunc(spans, func(a, b span) int { return a.lo - b.lo })
	merged := spans[:0]
	for _, s := range spans {
		if n := len(merged); n > 0 && s.lo <= merged[n-1].hi {
			merged[n-1].hi = max(merged[n-1].hi, s.hi)
			continue
		}
		merged = append(merged, s)
	}
	out := make([]string, 0, len(merged))
	for _, s := range merged {
		if s.lo == s.hi {
			out = append(out, strconv.Itoa(s.lo))
		} else {
			out = append(out, fmt.Sprintf("%d-%d", s.lo, s.hi))
		}
	}
	return out
}

// Counter is the state of a term with "then count".
type Counter struct {
	Filter  string `json:"filter"`
	Term    string `json:"term"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// Rules implements api.Firewall.
func (f *Feature) Rules(ctx context.Context) (string, error) {
	out, err := f.Run(ctx, "", append([]string{"list", "table"}, strings.Fields(table)...)...)
	return string(out), err
}

// Counters reads all counters.
func (f *Feature) Counters(ctx context.Context) ([]Counter, error) {
	raw, err := f.Run(ctx, "", "-j", "list", "counters")
	if err != nil {
		return nil, err
	}
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string `json:"name"`
				Packets uint64 `json:"packets"`
				Bytes   uint64 `json:"bytes"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, errors.Join(errors.New("nft: unexpected output"), err)
	}
	out := []Counter{}
	for _, e := range doc.Nftables {
		if e.Counter == nil {
			continue
		}
		filter, term, ok := strings.Cut(strings.TrimPrefix(e.Counter.Name, "c_"), "/")
		if ok {
			out = append(out, Counter{filter, term, e.Counter.Packets, e.Counter.Bytes})
		}
	}
	return out, nil
}
