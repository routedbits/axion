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
	asn = schema.Uint(1, 4294967294)
	// secretText is what both the kernel and the BIRD parser accept.
	secretText = schema.Match("<key>", `[!#-~]{1,80}`)
)

// sessionNodes may be set on a group and overridden on a neighbor.
func sessionNodes() []*schema.Node {
	return []*schema.Node{
		leaf("peer-as", "AS number of the neighbor (external groups)", asn),
		leaf("local-address", "Source address of the session", schema.Address),
		leaf("multihop", "Maximum number of hops to an external neighbor", schema.Uint(1, 255)),
		leaf("hold-time", "Seconds without a message until the session is closed", schema.Uint(3, 65535)),
		{Name: "authentication-key", Help: "TCP MD5 key", Kind: schema.Leaf, Type: secretText, Secret: true},
		flag("passive", "Wait for the neighbor to connect"),
		calls("import", "Policies for received routes, tried in order"),
		calls("export", "Policies for advertised routes, tried in order"),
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
	policy.Children = append(policy.Children, policyNodes()...)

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
	before := len(errs)
	validatePolicies(c, fail)
	sound := len(errs) == before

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
	pc := newCompiler(c)
	for _, g := range groups {
		for _, n := range g.Entries("neighbor") {
			where := fmt.Sprintf("protocols bgp group %s neighbor %s", g.Key, n.Key)
			if o, dup := seen[n.Key]; dup {
				fail("%s: is already in group %s", where, o)
			}
			seen[n.Key] = g.Key
			ses := session{g, n}
			validateNeighbor(ses, opts.Str("autonomous-system"), where, fail)
			for _, dir := range []string{"import", "export"} {
				if !sound {
					break // the same errors again for every neighbor
				}
				for _, call := range ses.strs(dir) {
					pc.compile(call, ses.env(c), func(format string, a ...any) {
						fail("%s: %s %s: "+format, append([]any{where, dir, call}, a...)...)
					})
				}
			}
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

// env returns the variables that every policy of the session can use.
func (s session) env(root *config.Node) map[string]string {
	own := root.Get("routing-options").Str("autonomous-system")
	peer := s.str("peer-as")
	if s.internal() {
		peer = own
	}
	env := globals(root)
	env["local-as"], env["peer-as"], env["peer-address"] = own, peer, s.neighbor.Key
	return env
}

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
