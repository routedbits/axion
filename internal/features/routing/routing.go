// Package routing translates static routes, routing policy and BGP to a BIRD
// configuration.
package routing

import (
	"cmp"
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
		leaf("port", "TCP port of the neighbor (default: 179)", schema.Uint(1, 65535)),
		leaf("keepalive-time", "Seconds between keepalives (default: a third of the hold time)", schema.Uint(1, 21845)),
		leaf("connect-retry-time", "Seconds between attempts to connect", schema.Uint(1, 65535)),
		flag("passive", "Wait for the neighbor to connect"),
		leaf("local-as", "Own AS number towards this neighbor, instead of the global one", asn),
		leaf("role", "Role of this router in the relationship, prevents route leaks (RFC 9234)", schema.Enum("provider", "customer", "peer", "rs-server", "rs-client")),
		flag("role-strict", "Refuse neighbors that do not announce a matching role"),
		flag("ttl-security", "Accept packets from the expected distance only (GTSM), the neighbor must do the same"),
		flag("bfd", "Detect failures quickly with BFD"),
		leaf("bfd-interval", "Milliseconds between BFD packets (default: 300)", schema.Uint(10, 60000)),
		leaf("bfd-multiplier", "Lost BFD packets until the session is closed (default: 3)", schema.Uint(1, 255)),
		leaf("graceful-restart", "Keep forwarding while a side restarts: aware (default) helps the neighbor only", schema.Enum("enable", "aware", "disable")),
		leaf("graceful-restart-time", "Seconds the neighbor should wait for this router", schema.Uint(1, 4095)),
		leaf("allow-own-as", "Accept paths that contain the own AS up to this many times", schema.Uint(1, 10)),
		flag("enforce-first-as", "Refuse routes that do not start with the AS of the neighbor"),
		flag("remove-private-as", "Remove private AS numbers from advertised paths"),
		flag("route-server-client", "Pass routes on without adding the own AS"),
		flag("extended-messages", "Allow messages of up to 65535 bytes"),
		flag("keep-filtered", "Remember rejected routes, for troubleshooting (needs more memory)"),
		calls("import", "Policies for received routes, tried in order"),
		calls("export", "Policies for advertised routes, tried in order"),
		flag("next-hop-self", "Advertise this router as next hop"),
		flag("route-reflector-client", "Reflect internal routes to and from this neighbor"),
		list("family", "Address family to exchange (default: that of the neighbor address)", schema.Enum("inet", "inet6"),
			leaf("prefix-limit", "Maximum number of accepted prefixes", schema.Uint(1, 100000000)),
			leaf("prefix-limit-action", "What to do beyond the limit (default: disable the session)", schema.Enum("warn", "block", "restart", "disable")),
			leaf("add-path", "Exchange several paths per prefix", schema.Enum("receive", "send", "both")),
			flag("extended-next-hop", "Allow IPv6 next hops for IPv4 routes (RFC 8950)")),
	}
}

// Schema implements engine.Feature.
func (Feature) Schema() []*schema.Node {
	neighbor := append([]*schema.Node{
		leaf("description", "Free text", schema.Text),
		flag("disable", "Keep the session down"),
		leaf("interface", "Interface of a link-local neighbor", interfaces.NameType),
	}, sessionNodes()...)
	// Without a peer-as, external neighbors may have any.
	listen := append([]*schema.Node{
		leaf("description", "Free text", schema.Text),
		flag("disable", "Accept no sessions"),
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
			box("forwarding-table", "What the kernel gets",
				calls("export", "Policies for routes to install; those that none decides on are installed"),
				leafList("source-address", "Source of packets sent by this router, one per family", schema.Address),
				leaf("multipath", "Share traffic between up to this many equal paths", schema.Uint(2, 64))),
			box("rpki", "Validation of route origins",
				list("server", "RPKI cache, reached with the RTR protocol", schema.Name,
					&schema.Node{Name: "address", Help: "Address of the server", Kind: schema.Leaf, Type: schema.Address, Required: true},
					leaf("port", "TCP port (default: 323)", schema.Uint(1, 65535)))),
			list("static", "Static route", schema.Prefix,
				leafList("next-hop", "Gateway; several share the traffic", schema.Address),
				leaf("interface", "Outgoing interface, required for link-local gateways", interfaces.NameType),
				flag("discard", "Drop packets silently"),
				flag("reject", "Drop packets and tell the sender"))),
		policy,
		box("protocols", "Routing protocols",
			box("bgp", "Border Gateway Protocol",
				list("group", "Neighbors with common settings", schema.Name,
					append(group,
						list("neighbor", "BGP neighbor", schema.Address, neighbor...),
						list("listen-range", "Accept sessions from any address in a prefix", schema.Prefix, listen...))...))),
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
	ft := opts.Get("forwarding-table")
	if a := ft.Strs("source-address"); len(a) == 2 && netip.MustParseAddr(a[0]).Is4() == netip.MustParseAddr(a[1]).Is4() || len(a) > 2 {
		fail("routing-options forwarding-table source-address: only one per address family")
	}
	if sound {
		for _, call := range ft.Strs("export") {
			pc.compile(call, kernelEnv(c), func(format string, a ...any) {
				fail("routing-options forwarding-table export %s: "+format, append([]any{call}, a...)...)
			})
		}
	}
	for _, g := range groups {
		for _, n := range members(g) {
			where := fmt.Sprintf("protocols bgp group %s %s %s", g.Key, n.Schema.Name, n.Key)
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
	addr := s.addr()
	peerAS := s.str("peer-as")
	switch {
	case s.internal() && peerAS != "" && peerAS != ownAS:
		fail("%s: peer-as of an internal session must be the own AS", where)
	case !s.internal() && peerAS == "" && !s.ranged():
		fail("%s: missing peer-as", where)
	case !s.internal() && peerAS == ownAS:
		fail("%s: peer-as is the own AS, but the group is external", where)
	}
	if s.has("route-reflector-client") && !s.internal() {
		fail("%s: route-reflector-client needs an internal group", where)
	}
	for _, name := range []string{"role", "ttl-security", "enforce-first-as", "remove-private-as", "route-server-client", "local-as"} {
		if s.internal() && s.has(name) {
			fail("%s: %s is for external groups", where, name)
		}
	}
	if s.has("bfd") && !s.has("local-address") && (s.internal() || s.has("multihop")) {
		fail("%s: bfd over several hops needs a local-address", where)
	}
	if s.has("role-strict") && !s.has("role") {
		fail("%s: role-strict needs a role", where)
	}
	if hold, keep := s.node("hold-time").Int("hold-time", 240), s.node("keepalive-time").Int("keepalive-time", 0); keep >= hold {
		fail("%s: keepalive-time must be shorter than the hold-time of %d s", where, hold)
	}
	if s.has("multihop") && s.internal() {
		fail("%s: multihop is for external groups, internal sessions always allow it", where)
	}
	if local := s.str("local-address"); local != "" && netip.MustParseAddr(local).Is4() != addr.Is4() {
		fail("%s: local-address has another address family", where)
	}
	if linkLocal := addr.Is6() && addr.IsLinkLocalUnicast(); linkLocal != s.neighbor.Has("interface") && !s.ranged() {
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

// members returns the neighbors and listening ranges of a group.
func members(group *config.Node) []*config.Node {
	return append(group.Entries("neighbor"), group.Entries("listen-range")...)
}

// Peers returns where BGP neighbors connect from.
func Peers(root *config.Node) (out []netip.Prefix) {
	for _, g := range root.Get("protocols", "bgp").Entries("group") {
		for _, n := range members(g) {
			if s := (session{g, n}); s.ranged() {
				out = append(out, netip.MustParsePrefix(n.Key))
			} else {
				out = append(out, netip.PrefixFrom(s.addr(), s.addr().BitLen()))
			}
		}
	}
	return out
}

// session looks up settings of a neighbor, falling back to its group.
type session struct{ group, neighbor *config.Node }

func (s session) ranged() bool { return s.neighbor.Schema.Name == "listen-range" }

// addr is the address of the neighbor, or the first one of the range.
func (s session) addr() netip.Addr {
	if s.ranged() {
		return netip.MustParsePrefix(s.neighbor.Key).Addr()
	}
	return netip.MustParseAddr(s.neighbor.Key)
}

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
	if l := s.str("local-as"); l != "" {
		own = l
	}
	env["local-as"], env["peer-as"], env["peer-address"] = own, cmp.Or(peer, "0"), s.addr().String()
	return env
}

// kernelEnv is the counterpart for the forwarding table, which has no peer.
func kernelEnv(root *config.Node) map[string]string {
	env := globals(root)
	env["local-as"], env["peer-as"], env["peer-address"] = root.Get("routing-options").Str("autonomous-system"), "0", "0.0.0.0"
	return env
}

// families returns the exchanged families and their settings.
func (s session) families() (names []string, settings map[string]*config.Node) {
	settings = map[string]*config.Node{}
	entries := s.neighbor.Entries("family")
	if len(entries) == 0 {
		entries = s.group.Entries("family")
	}
	for _, f := range entries {
		names = append(names, f.Key)
		settings[f.Key] = f
	}
	if len(names) == 0 {
		names = []string{"inet"}
		if s.addr().Is6() {
			names = []string{"inet6"}
		}
	}
	slices.Sort(names)
	return names, settings
}
