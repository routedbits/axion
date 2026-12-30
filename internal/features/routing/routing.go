// Package routing translates static routes, routing policy and BGP to a BIRD
// configuration.
package routing

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/jvoss/axion/internal/config"
	"github.com/jvoss/axion/internal/features/interfaces"
	"github.com/jvoss/axion/internal/features/prefixlist"
	"github.com/jvoss/axion/internal/schema"
)

// Daemon is the part of BIRD that the feature needs.
type Daemon interface {
	Check(ctx context.Context, conf string) error
	Configure(ctx context.Context, conf string) error
}

// Feature implements engine.Feature.
type Feature struct{ Daemon Daemon }

// Name implements engine.Feature.
func (Feature) Name() string { return "routing" }

// Check implements engine.Feature.
func (f Feature) Check(ctx context.Context, c *config.Node) error {
	return f.Daemon.Check(ctx, Render(c))
}

// Apply implements engine.Feature.
func (f Feature) Apply(ctx context.Context, c *config.Node) error {
	return f.Daemon.Configure(ctx, Render(c))
}

func leaf(name, help string, t schema.Type) *schema.Node {
	return &schema.Node{Name: name, Help: help, Kind: schema.Leaf, Type: t}
}

func leafList(name, help string, t schema.Type) *schema.Node {
	return &schema.Node{Name: name, Help: help, Kind: schema.LeafList, Type: t}
}

func flag(name, help string) *schema.Node {
	return &schema.Node{Name: name, Help: help, Kind: schema.Flag}
}

func box(name, help string, children ...*schema.Node) *schema.Node {
	return &schema.Node{Name: name, Help: help, Children: children}
}

func list(name, help string, key schema.Type, children ...*schema.Node) *schema.Node {
	return &schema.Node{Name: name, Help: help, Kind: schema.List, Type: key, Children: children}
}

func ref(n *schema.Node, path ...string) *schema.Node {
	n.Ref = path
	return n
}

var (
	asn       = schema.Uint(1, 4294967294)
	community = schema.Func("<as:value[:value]>", parseCommunity)
	// secretText is what both the kernel and the BIRD parser accept.
	secretText = schema.Match("<key>", `[!#-~]{1,80}`)
)

func parseCommunity(s string) (string, error) {
	var a, b, c uint32
	var rest string
	if n, _ := fmt.Sscanf(s+" ", "%d:%d:%d%s", &a, &b, &c, &rest); n == 3 {
		return fmt.Sprintf("%d:%d:%d", a, b, c), nil
	}
	var x, y uint16
	if n, _ := fmt.Sscanf(s+" ", "%d:%d%s", &x, &y, &rest); n == 2 {
		return fmt.Sprintf("%d:%d", x, y), nil
	}
	return "", fmt.Errorf("%q is not a community (16:16 bit) or large community (32:32:32 bit)", s)
}

// sessionNodes may be set on a group and overridden on a neighbor.
func sessionNodes() []*schema.Node {
	return []*schema.Node{
		leaf("peer-as", "AS number of the neighbor (external groups)", asn),
		leaf("local-address", "Source address of the session", schema.Address),
		leaf("multihop", "Maximum number of hops to an external neighbor", schema.Uint(1, 255)),
		leaf("hold-time", "Seconds without a message until the session is closed", schema.Uint(3, 65535)),
		{Name: "authentication-key", Help: "TCP MD5 key", Kind: schema.Leaf, Type: secretText, Secret: true},
		flag("passive", "Wait for the neighbor to connect"),
		ref(leafList("import", "Policies for received routes, tried in order", schema.Name), "policy-options", "policy-statement"),
		ref(leafList("export", "Policies for advertised routes, tried in order", schema.Name), "policy-options", "policy-statement"),
		flag("next-hop-self", "Advertise this router as next hop"),
		flag("route-reflector-client", "Reflect internal routes to and from this neighbor"),
		list("family", "Address family to exchange (default: that of the neighbor address)", schema.Enum("inet", "inet6"),
			leaf("prefix-limit", "Shut the session down when it sends more prefixes", schema.Uint(1, 100000000))),
	}
}

// Schema implements engine.Feature.
func (Feature) Schema() []*schema.Node {
	neighbor := append([]*schema.Node{
		leaf("description", "Free text", schema.Text),
		flag("disable", "Keep the session down"),
		leaf("interface", "Interface of a link-local neighbor", interfaces.NameType),
	}, sessionNodes()...)
	group := append([]*schema.Node{
		leaf("type", "Kind of session", schema.Enum("external", "internal")),
	}, sessionNodes()...)
	group[0].Required = true

	policy := prefixlist.Schema()[0]
	policy.Children = append(policy.Children,
		list("community", "Named set of communities", schema.Name,
			leafList("members", "Standard or large communities", community)),
		list("policy-statement", "Ordered list of terms", schema.Name,
			list("term", "Rule", schema.Name,
				box("from", "Conditions, all of which must match",
					leafList("protocol", "Origin of the route", schema.Enum("bgp", "static", "direct")),
					leaf("family", "Address family", schema.Enum("inet", "inet6")),
					ref(leafList("prefix-list", "Exact match with a member of a prefix list", schema.Name), prefixlist.Ref...),
					list("route-filter", "Match a range of prefixes", schema.Prefix,
						leaf("match", "exact (default), orlonger or longer", schema.Enum("exact", "orlonger", "longer")),
						leaf("upto", "Prefix itself and longer ones up to this length", schema.Uint(0, 128))),
					ref(leafList("community", "At least one member of a named community is present", schema.Name), "policy-options", "community"),
					leafList("origin-as", "AS that originated the route", asn)),
				box("then", "Actions; without accept or reject the next term is tried",
					leaf("local-preference", "Set the local preference", schema.Uint(0, 4294967295)),
					leaf("metric", "Set the MED", schema.Uint(0, 4294967295)),
					leaf("as-path-prepend", "Prepend the own AS this many times", schema.Uint(1, 20)),
					box("community", "Change communities",
						ref(leafList("set", "Replace all communities", schema.Name), "policy-options", "community"),
						ref(leafList("add", "Add communities", schema.Name), "policy-options", "community"),
						ref(leafList("delete", "Remove communities", schema.Name), "policy-options", "community")),
					flag("accept", "Accept the route"),
					flag("reject", "Reject the route")))))

	return []*schema.Node{
		box("routing-options", "Settings shared by all routing protocols",
			leaf("router-id", "Unique ID, usually an address of this router", schema.IPv4),
			leaf("autonomous-system", "Own AS number", asn),
			list("static", "Static route", schema.Prefix,
				leafList("next-hop", "Gateway; several share the traffic", schema.Address),
				leaf("interface", "Outgoing interface, required for link-local gateways", interfaces.NameType),
				flag("discard", "Drop packets silently"),
				flag("reject", "Drop packets and tell the sender"))),
		policy,
		box("protocols", "Routing protocols",
			box("bgp", "Border Gateway Protocol",
				list("group", "Neighbors with common settings", schema.Name,
					append(group, list("neighbor", "BGP neighbor", schema.Address, neighbor...))...))),
	}
}

// Validate implements engine.Feature.
func (Feature) Validate(c *config.Node) []error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	validateStatic(c, fail)
	validatePolicy(c, fail)

	opts := c.Get("routing-options")
	groups := c.Get("protocols", "bgp").Entries("group")
	if len(groups) > 0 {
		for _, need := range []string{"router-id", "autonomous-system"} {
			if !opts.Has(need) {
				fail("protocols bgp: needs routing-options %s", need)
			}
		}
	}
	if opts.Str("router-id") == "0.0.0.0" {
		fail("routing-options router-id: must not be 0.0.0.0")
	}
	seen := map[string]string{}
	for _, g := range groups {
		for _, n := range g.Entries("neighbor") {
			where := fmt.Sprintf("protocols bgp group %s neighbor %s", g.Key, n.Key)
			if o, dup := seen[n.Key]; dup {
				fail("%s: is already in group %s", where, o)
			}
			seen[n.Key] = g.Key
			validateNeighbor(session{g, n}, opts.Str("autonomous-system"), where, fail)
		}
	}
	return errs
}

func validateNeighbor(s session, ownAS, where string, fail func(string, ...any)) {
	addr := netip.MustParseAddr(s.neighbor.Key)
	peerAS := s.str("peer-as")
	switch {
	case s.internal() && peerAS != "" && peerAS != ownAS:
		fail("%s: peer-as of an internal session must be the own AS", where)
	case !s.internal() && peerAS == "":
		fail("%s: missing peer-as", where)
	case !s.internal() && peerAS == ownAS:
		fail("%s: peer-as is the own AS, but the group is external", where)
	}
	if s.has("route-reflector-client") && !s.internal() {
		fail("%s: route-reflector-client needs an internal group", where)
	}
	if s.has("multihop") && s.internal() {
		fail("%s: multihop is for external groups, internal sessions always allow it", where)
	}
	if local := s.str("local-address"); local != "" && netip.MustParseAddr(local).Is4() != addr.Is4() {
		fail("%s: local-address has another address family", where)
	}
	if linkLocal := addr.Is6() && addr.IsLinkLocalUnicast(); linkLocal != s.neighbor.Has("interface") {
		fail("%s: interface must be given for link-local neighbors, and only for them", where)
	}
}

func validateStatic(c *config.Node, fail func(string, ...any)) {
	for _, r := range c.Get("routing-options").Entries("static") {
		where := "routing-options static " + r.Key
		via := r.Has("next-hop") || r.Has("interface")
		n := 0
		for _, b := range []bool{via, r.Has("discard"), r.Has("reject")} {
			if b {
				n++
			}
		}
		if n != 1 {
			fail("%s: needs exactly one of next-hop/interface, discard or reject", where)
		}
		v4 := netip.MustParsePrefix(r.Key).Addr().Is4()
		for _, h := range r.Strs("next-hop") {
			a := netip.MustParseAddr(h)
			if a.Is4() != v4 {
				fail("%s: next-hop %s has another address family", where, h)
			}
			if a.Is6() && a.IsLinkLocalUnicast() && !r.Has("interface") {
				fail("%s: link-local next-hop %s needs an interface", where, h)
			}
		}
	}
}

func validatePolicy(c *config.Node, fail func(string, ...any)) {
	po := c.Get("policy-options")
	for _, p := range po.Entries("policy-statement") {
		for _, t := range p.Entries("term") {
			where := fmt.Sprintf("policy-options policy-statement %s term %s", p.Key, t.Key)
			then := t.Get("then")
			if then == nil {
				fail("%s: has no action", where)
			}
			if then.Has("accept") && then.Has("reject") {
				fail("%s: accept and reject exclude each other", where)
			}
			if then.Has("as-path-prepend") && !c.Get("routing-options").Has("autonomous-system") {
				fail("%s: as-path-prepend needs routing-options autonomous-system", where)
			}
			for _, f := range t.Get("from").Entries("route-filter") {
				prefix := netip.MustParsePrefix(f.Key)
				if f.Has("match") && f.Has("upto") {
					fail("%s: route-filter %s: match and upto exclude each other", where, f.Key)
				}
				if u := f.Int("upto", prefix.Bits()); u < prefix.Bits() || u > prefix.Addr().BitLen() {
					fail("%s: route-filter %s: upto must be from %d to %d", where, f.Key, prefix.Bits(), prefix.Addr().BitLen())
				}
				if f.Str("match") == "longer" && prefix.IsSingleIP() {
					fail("%s: route-filter %s: nothing is longer", where, f.Key)
				}
			}
		}
	}
	for _, com := range po.Entries("community") {
		if len(com.Strs("members")) == 0 {
			fail("policy-options community %s: has no members", com.Key)
		}
	}
}

// session looks up settings of a neighbor, falling back to its group.
type session struct{ group, neighbor *config.Node }

func (s session) node(name string) *config.Node {
	if s.neighbor.Has(name) {
		return s.neighbor
	}
	return s.group
}
func (s session) str(name string) string    { return s.node(name).Str(name) }
func (s session) strs(name string) []string { return s.node(name).Strs(name) }
func (s session) has(name string) bool      { return s.node(name).Has(name) }
func (s session) internal() bool            { return s.group.Str("type") == "internal" }

// families returns the exchanged families with their prefix limit (0: none).
func (s session) families() (names []string, limit map[string]int) {
	limit = map[string]int{}
	entries := s.neighbor.Entries("family")
	if len(entries) == 0 {
		entries = s.group.Entries("family")
	}
	for _, f := range entries {
		names = append(names, f.Key)
		limit[f.Key] = f.Int("prefix-limit", 0)
	}
	if len(names) == 0 {
		names = []string{"inet"}
		if netip.MustParseAddr(s.neighbor.Key).Is6() {
			names = []string{"inet6"}
		}
	}
	slices.Sort(names)
	return names, limit
}
