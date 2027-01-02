// Package routing translates static routes, routing policy and BGP to a BIRD
// configuration.
package routing

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/prefixlist"
	"github.com/routedbits/axion/internal/gateway"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/relay"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/vrf"
)

// Daemon is the part of BIRD that the feature needs.
type Daemon interface {
	Check(ctx context.Context, conf string) error
	Configure(ctx context.Context, conf string) error
}

// Feature implements engine.Feature.
type Feature struct {
	Daemon Daemon
	// SetStations tells the relay about all BMP stations. BIRD connects to them through it.
	SetStations func([]relay.Target)
	// Held, if set, tells whether BGP and RPKI must stay down for want of memory.
	Held func() bool
	// Names, if set, knows the addresses of servers with a name.
	Names Names
	// Gateways, if set, knows which gateways do not answer.
	Gateways Gateways
	// Maintenance, if set, tells what is being taken out of service.
	Maintenance func() []maintenance.Work
	// Drained, if set, is told what runs over the interfaces in maintenance.
	Drained func(maintenance.Scope)
	// LinkLocals, if set, returns the addresses that the kernel gives the interfaces.
	LinkLocals func() map[string]netip.Addr
}

// Gateways watches the gateways of static routes.
type Gateways interface {
	Configure(checks []gateway.Check)
	Down(c gateway.Check) bool
}

// Names looks up names without making anybody wait.
type Names interface {
	// Configure sets the names that are needed.
	Configure(names []string)
	// Address returns the zero address as long as it is unknown.
	Address(name string) netip.Addr
}

// Name implements engine.Feature.
func (Feature) Name() string { return "routing" }

// Check implements engine.Feature.
func (f Feature) Check(ctx context.Context, c *config.Node) error {
	return f.Daemon.Check(ctx, render(c, false, unknown, answering, f.work(), unknown))
}

// Apply implements engine.Feature.
func (f Feature) Apply(ctx context.Context, c *config.Node) error {
	var address lookup = unknown
	if f.Names != nil {
		f.Names.Configure(serverNames(c))
		address = f.Names.Address
	}
	f.SetStations(stations(c, address))
	down := answering
	if f.Gateways != nil {
		f.Gateways.Configure(gatewayChecks(c))
		down = f.Gateways.Down
	}
	linkLocal := lookup(unknown)
	if f.LinkLocals != nil && c.Get("protocols").Has("vrrp") {
		all := f.LinkLocals()
		linkLocal = func(ifname string) netip.Addr { return all[ifname] }
	}
	work := f.work()
	if err := f.Daemon.Configure(ctx, render(c, f.Held != nil && f.Held(), address, down, work, linkLocal)); err != nil {
		return err
	}
	if f.Drained != nil {
		f.Drained(drainedBy(c, work))
	}
	return nil
}

func (f Feature) work() []maintenance.Work {
	if f.Maintenance == nil {
		return nil
	}
	return f.Maintenance()
}

func unknown(string) netip.Addr { return netip.Addr{} }

// serverNames lists the RPKI servers and BMP stations that are not given by
// address.
func serverNames(c *config.Node) (out []string) {
	for _, s := range slices.Concat(c.Get("routing-options", "rpki").Entries("server"), c.Get("routing-options", "bmp").Entries("station")) {
		if s.Has("disable") {
			continue
		}
		if _, err := netip.ParseAddr(s.Str("address")); err != nil {
			out = append(out, s.Str("address"))
		}
	}
	return out
}

// Short names, because there are so many nodes here.
var (
	leaf     = schema.NewLeaf
	leafList = schema.NewLeafList
	flag     = schema.NewFlag
	box      = schema.NewContainer
	list     = schema.NewList
)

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
		leaf("local-interface", "Interface whose address is the source address, such as dum0", interfaces.NameType),
		leaf("multihop", "Maximum number of hops to an external neighbor that is not directly connected", schema.Uint(1, 255)),
		leaf("hold-time", "Hold time in seconds", schema.Uint(3, 65535)),
		{Name: "authentication-key", Help: "TCP MD5 key", Kind: schema.Leaf, Type: secretText, Secret: true},
		leaf("port", "TCP port of the neighbor (default: 179)", schema.Uint(1, 65535)),
		leaf("keepalive-time", "Keepalive interval in seconds (default: a third of the hold time)", schema.Uint(1, 21845)),
		leaf("connect-retry-time", "Seconds between connection attempts", schema.Uint(1, 65535)),
		flag("passive", "Do not initiate the connection"),
		leaf("local-as", "Local AS number for this neighbor, instead of the global one", asn),
		leaf("role", "BGP role of this router, prevents route leaks (RFC 9234)", schema.Enum("provider", "customer", "peer", "rs-server", "rs-client")),
		flag("role-strict", "Require a matching role from the neighbor"),
		flag("ttl-security", "TTL security (GTSM), must also be configured on the neighbor"),
		flag("bfd", "Enable BFD for fast failure detection"),
		leaf("bfd-interval", "BFD interval in milliseconds (default: 300)", schema.Uint(10, 60000)),
		leaf("bfd-multiplier", "Number of lost BFD packets until the session is closed (default: 3)", schema.Uint(1, 255)),
		leaf("graceful-restart", "Graceful restart; helper only supports restarts of the neighbor (default: helper)", schema.Enum("enable", "helper", "disable")),
		leaf("graceful-restart-time", "Seconds that the neighbor keeps routes during a restart of this router", schema.Uint(1, 4095)),
		leaf("long-lived-graceful-restart-time", "Seconds to keep stale routes of a failed neighbor as a last resort (RFC 9494)", schema.Uint(1, 16777215)),
		leaf("allow-own-as", "Number of times that the local AS may occur in received paths", schema.Uint(1, 10)),
		flag("enforce-first-as", "Reject routes whose first AS is not that of the neighbor"),
		flag("remove-private-as", "Remove private AS numbers from advertised paths"),
		flag("route-server-client", "Advertise routes without prepending the local AS, as a route server"),
		flag("extended-messages", "Allow messages of up to 65535 bytes"),
		flag("keep-received", "Store routes as received, including rejected ones, for troubleshooting; uses more memory"),
		calls("import", "Policies for received routes, in order; external sessions accept nothing without one"),
		calls("export", "Policies for advertised routes, in order; external sessions advertise nothing without one"),
		maintenanceNode(),
		flag("next-hop-self", "Advertise this router as next hop"),
		flag("next-hop-unchanged", "Do not change the next hop, for external neighbors"),
		leaf("cluster-id", "Cluster ID of this route reflector (default: the router-id)", schema.IPv4),
		flag("route-reflector-client", "Neighbor is a route reflector client"),
		list("family", "Address family (default: that of the neighbor address)", schema.Enum("inet", "inet6"),
			leaf("prefix-limit", "Maximum number of accepted prefixes", schema.Uint(1, 100000000)),
			leaf("receive-limit", "Maximum number of received prefixes, including rejected ones, which use memory with keep-received or BMP pre-policy", schema.Uint(1, 100000000)),
			leaf("prefix-limit-action", "Action when prefix-limit or receive-limit is exceeded (default: disable)", schema.Enum("warn", "block", "restart", "disable")),
			leaf("advertise-limit", "Maximum number of advertised prefixes, or the session is closed", schema.Uint(1, 100000000)),
			leaf("add-path", "Receive or send several paths per prefix (ADD-PATH)", schema.Enum("receive", "send", "both")),
			flag("extended-next-hop", "Allow IPv6 next hops for IPv4 routes (RFC 8950)")),
	}
}

// staticNodes are the statements of a static route and of its backups.
func staticNodes() []*schema.Node {
	return []*schema.Node{
		leafList("next-hop", "Gateway; traffic is shared between several", schema.Address),
		leaf("interface", "Outgoing interface, required for link-local gateways", interfaces.NameType),
		flag("discard", "Drop packets silently"),
		flag("reject", "Drop packets and send an error to the sender"),
		box("check", "Gateway check with pings; a route that fails is avoided",
			flag("enable", "Enable the check of each next hop"),
			leaf("address", "Host behind the gateway to ping instead of the gateway", schema.Address),
			leaf("interval", "Seconds between pings (default: 1)", schema.Uint(1, 60)),
			leaf("failures", "Consecutive lost pings until the route is avoided (default: 3)", schema.Uint(1, 100)),
			leaf("successes", "Consecutive replies until the route is used again (default: 10)", schema.Uint(1, 100))),
	}
}

// Schema implements engine.Feature.
func (Feature) Schema() []*schema.Node {
	policy := prefixlist.Schema()[0]
	policy.Children = append(policy.Children, policyNodes()...)

	// Nodes have a place in one tree only, so each part gets its own.
	options := func(more ...*schema.Node) *schema.Node {
		help := "Router ID, AS number, static routes, and forwarding table"
		if len(more) > 0 {
			help = "Router ID, AS number, static routes, forwarding table, RPKI, and BMP"
		}
		return box("routing-options", help, append([]*schema.Node{
			leaf("router-id", "Router ID, usually an IPv4 address of this router", schema.IPv4),
			leaf("autonomous-system", "Local AS number", asn),
			box("forwarding-table", "Routes in the kernel",
				calls("export", "Policies for routes to install in the kernel; routes that no term decides are installed"),
				leafList("source-address", "Source address of connections from this router, one per address family", schema.Address),
				leaf("multipath", "Maximum number of equal-cost paths that share traffic", schema.Uint(2, 64)),
				leaf("sync-interval", "Seconds between consistency checks of the kernel routes (default: 900); a change reinstalls all routes", schema.Uint(60, 86400))),
			list("static", "Static route", schema.Prefix, append(staticNodes(),
				list("backup", "Backup route, active while there is no other route to the prefix; lowest number first", schema.Uint(1, maxBackup),
					staticNodes()...))...),
		}, more...)...)
	}
	rpki := box("rpki", "RPKI origin validation",
		list("server", "RPKI server, with the RTR protocol", schema.Name,
			&schema.Node{Name: "address", Help: "Name or address of the server", Kind: schema.Leaf, Type: schema.Host, Required: true},
			leaf("port", "TCP port (default: 323)", schema.Uint(1, 65535)),
			leaf("version", "Highest RTR protocol version, 0 for old servers that refuse 1 (default: 1)", schema.Uint(0, 1)),
			leaf("refresh-time", "Seconds between updates, overrides the server (default: 3600)", schema.Uint(1, 86400)),
			leaf("retry-time", "Seconds to wait after a failure, overrides the server (default: 600)", schema.Uint(1, 7200)),
			leaf("expire-time", "Seconds until data of an unreachable server expires, overrides the server (default: 7200)", schema.Uint(600, 172800)),
			vrf.Selector(),
			flag("disable", "Disable the server and discard its data")))
	bmp := box("bmp", "BGP Monitoring Protocol (RFC 7854)",
		list("station", "BMP collector", schema.Name,
			&schema.Node{Name: "address", Help: "Name or address of the collector", Kind: schema.Leaf, Type: schema.Host, Required: true},
			leaf("port", fmt.Sprintf("TCP port (default: %d)", bmpPort), schema.Uint(1, 65535)),
			vrf.Selector(),
			leaf("local-address", "Source address", schema.Address),
			leafList("monitor", "Routes to report, before or after the import policy (default: post-policy); pre-policy uses more memory", schema.Enum(prePolicy, postPolicy)),
			leaf("buffer-limit", fmt.Sprintf("MiB to buffer for a slow collector before the connection is closed (default: %d)", bufferLimit), schema.Uint(1, 4096))))
	return []*schema.Node{
		options(rpki, bmp),
		policy,
		protocols(),
		advertisementNodes(),
		{Name: "routing-instances", Help: "Routing instances (VRF)", Kind: schema.List, Type: vrf.NameType, Grouped: true, Children: []*schema.Node{
			leaf("description", "Free text", schema.Text),
			leafList("interface", "Interfaces that belong to this instance", interfaces.NameType),
			leaf("route-distinguisher", "Route distinguisher, identifies the instance in BMP reports, such as 64496:1", distinguisher),
			options(),
			protocols(),
			list("import-from", "Import routes from another instance", instanceRef,
				calls("policy", "Policies that select the routes to import")),
		}},
	}
}

var distinguisher = schema.Func("<as:number|address:number>", func(s string) (string, error) {
	d, err := relay.ParseDistinguisher(s)
	if err != nil {
		return "", err
	}
	return d.String(), nil
})

// instanceRef also accepts the default instance.
var instanceRef = schema.Pointing(vrf.NameType, func(v string) []string {
	if v == vrf.Default {
		return nil
	}
	return []string{"routing-instances", v}
}, func(_ string, path []string) string { return path[len(path)-1] })

// neighborType is an address. Link-local ones may have an interface, as they
// are only unique on a link.
var neighborType = schema.Pointing(schema.Func("<address[%interface]>", func(s string) (string, error) {
	address, name, zoned := strings.Cut(s, "%")
	address, err := schema.Address.Parse(address)
	if err != nil || !zoned {
		return address, err
	}
	if a := netip.MustParseAddr(address); !a.Is6() || !a.IsLinkLocalUnicast() {
		return "", fmt.Errorf("%s is not a link-local IPv6 address, which are the only ones with an interface", address)
	}
	name, err = interfaces.NameType.Parse(name)
	return address + "%" + name, err
}), func(v string) []string {
	if _, name, zoned := strings.Cut(v, "%"); zoned {
		return interfaces.Path(name)
	}
	return nil
}, func(v string, path []string) string {
	address, name, _ := strings.Cut(v, "%")
	return address + "%" + interfaces.NameType.(schema.Pointer).Retarget(name, path)
})

func protocols() *schema.Node {
	neighbor := append([]*schema.Node{
		leaf("description", "Free text", schema.Text),
		flag("disable", "Disable the session"),
		leaf("interface", "Interface of a link-local neighbor, same as <address>%<interface>", interfaces.NameType),
	}, sessionNodes()...)
	// Without a peer-as, external neighbors may have any.
	listen := append([]*schema.Node{
		leaf("description", "Free text", schema.Text),
		flag("disable", "Disable the range"),
	}, sessionNodes()...)
	group := append([]*schema.Node{
		leaf("type", "Session type", schema.Enum("external", "internal")),
	}, sessionNodes()...)
	group[0].Required = true
	return box("protocols", "Routing protocols",
		box("bgp", "Border Gateway Protocol",
			maintenanceNode(),
			list("group", "Group of neighbors with common settings", schema.Name,
				append(group,
					list("neighbor", "BGP neighbor", neighborType, neighbor...),
					list("listen-range", "Prefix of dynamic neighbors", schema.Prefix, listen...))...)))
}

// Validate implements engine.Feature.
func (Feature) Validate(c *config.Node) []error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	validatePolicies(c, fail)
	validateAdvertisements(c, fail)
	for _, s := range c.Get("routing-options", "rpki").Entries("server") {
		for _, name := range []string{"refresh-time", "retry-time"} {
			// The defaults are only the first value until the server tells its own.
			if t, e := s.Int(name, 0), s.Int("expire-time", 7200); (s.Has(name) || s.Has("expire-time")) && max(t, 1) >= e {
				fail("routing-options rpki server %s: %s must be shorter than the expire-time of %d s", s.Key, name, e)
			}
		}
	}
	v := validator{root: c, pc: newCompiler(c), sound: len(errs) == 0}
	owner, distinguishers, names := map[string]string{}, map[string]string{}, map[string]string{}
	for _, i := range instances(c) {
		where := ""
		if i.Name != "" {
			where = "routing-instances " + i.Name + " "
			for _, name := range i.Node.Strs("interface") {
				if o := owner[name]; o != "" {
					fail("%sinterface %s: is already in instance %s", where, name, o)
				}
				owner[name] = i.Name
				if interfaces.Find(c, name) == nil {
					fail("%sinterface %s: is not configured", where, name)
				}
			}
			if rd := i.Node.Str("route-distinguisher"); rd != "" {
				if o, used := distinguishers[rd]; used {
					fail("%sroute-distinguisher %s: is already that of %s", where, rd, o)
				}
				distinguishers[rd] = i.Name
			}
			// The kernel and BIRD can tell them apart, but people mix them up.
			lower := strings.ToLower(i.Name)
			if lower == vrf.Default {
				fail("%s: this name is reserved", strings.TrimSpace(where))
			} else if o := names[lower]; o != "" {
				fail("%s: differs from %s only in capital letters", strings.TrimSpace(where), o)
			}
			names[lower] = i.Name
		}
		v.instance(i, func(format string, a ...any) { fail(where+format, a...) })
	}
	return errs
}

type validator struct {
	root  *config.Node
	pc    *compiler
	sound bool // the policies are
}

// calls checks how policies are called.
func (v validator) calls(calls []string, env map[string]string, where string, fail func(string, ...any)) {
	if !v.sound {
		return // the same errors again for every use
	}
	for _, call := range calls {
		v.pc.compile(call, env, func(format string, a ...any) {
			fail("%s %s: "+format, append([]any{where, call}, a...)...)
		})
	}
}

func (v validator) instance(i instance, fail func(string, ...any)) {
	validateStatic(i.Node, fail)
	opts := i.Node.Get("routing-options")
	groups := i.Node.Get("protocols", "bgp").Entries("group")
	if len(groups) > 0 {
		for _, need := range []string{"router-id", "autonomous-system"} {
			if i.option(need) == "" {
				fail("protocols bgp: needs routing-options %s", need)
			}
		}
	}
	if opts.Str("router-id") == "0.0.0.0" {
		fail("routing-options router-id: must not be 0.0.0.0")
	}
	ft := opts.Get("forwarding-table")
	if a := ft.Strs("source-address"); len(a) == 2 && netip.MustParseAddr(a[0]).Is4() == netip.MustParseAddr(a[1]).Is4() || len(a) > 2 {
		fail("routing-options forwarding-table source-address: only one per address family")
	}
	v.pc.sends = true
	v.calls(ft.Strs("export"), i.env(), "routing-options forwarding-table export", fail)
	v.pc.sends = false
	for _, from := range i.Node.Entries("import-from") {
		if from.Key == i.Name || from.Key != vrf.Default && v.root.Entry("routing-instances", from.Key) == nil {
			fail("import-from %s: is not another instance", from.Key)
		}
		if !from.Has("policy") {
			fail("import-from %s: needs a policy", from.Key)
		}
		v.calls(from.Strs("policy"), i.env(), "import-from "+from.Key+" policy", fail)
	}
	seen := map[string]string{}
	passwords := map[netip.Addr]string{}
	for _, g := range groups {
		for _, n := range members(g) {
			where := fmt.Sprintf("protocols bgp group %s %s %s", g.Key, n.Schema.Name, n.Key)
			s := session{i, g, n}
			key := n.Key
			if !s.ranged() {
				key = s.zoned().String() // both ways to write the interface are the same
			}
			if o, dup := seen[key]; dup {
				fail("%s: is already in group %s", where, o)
			}
			seen[key] = g.Key
			if a := s.addr(); !s.ranged() && s.link() != "" {
				// The kernel finds the password by address, whatever the interface.
				password := s.str("authentication-key")
				if o, known := passwords[a]; known && o != password {
					fail("%s: neighbors with the same link-local address need the same authentication-key, or all none", where)
				}
				passwords[a] = password
			}
			validateNeighbor(s, i.option("autonomous-system"), where, fail)
			for _, dir := range []string{"import", "export"} {
				v.pc.sends = dir == "export"
				v.calls(s.strs(dir), s.env(), where+": "+dir, fail)
				v.calls(s.maintenance(dir), s.env(), where+": maintenance "+dir, fail)
			}
			v.pc.sends = false
		}
	}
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
	if s.str("local-interface") != "" && s.str("local-address") == "" && s.source() == "" {
		fail("%s: local-interface %s has no fitting address in this routing instance", where, s.str("local-interface"))
	}
	if s.neighbor.Has("local-address") && s.neighbor.Has("local-interface") || s.group.Has("local-address") && s.group.Has("local-interface") {
		fail("%s: local-address and local-interface exclude each other", where)
	}
	if s.has("next-hop-self") && s.has("next-hop-unchanged") {
		fail("%s: next-hop-self and next-hop-unchanged exclude each other", where)
	}
	if s.has("cluster-id") && !s.has("route-reflector-client") {
		fail("%s: cluster-id needs route-reflector-client", where)
	}
	if s.has("route-reflector-client") && !s.internal() {
		fail("%s: route-reflector-client needs an internal group", where)
	}
	for _, name := range []string{"role", "ttl-security", "enforce-first-as", "remove-private-as", "route-server-client", "local-as", "next-hop-unchanged"} {
		if s.internal() && s.has(name) {
			fail("%s: %s is for external groups", where, name)
		}
	}
	if s.has("bfd") && s.source() == "" && (s.internal() || s.has("multihop")) {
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
	if local := s.source(); local != "" && netip.MustParseAddr(local).Is4() != addr.Is4() {
		fail("%s: local-address has another address family", where)
	}
	if linkLocal := addr.Is6() && addr.IsLinkLocalUnicast(); linkLocal != (s.link() != "") && !s.ranged() {
		fail("%s: interface must be given for link-local neighbors, and only for them, such as fe80::1%%eth1", where)
	}
	if strings.Contains(s.neighbor.Key, "%") && s.neighbor.Has("interface") {
		fail("%s: the interface is given twice", where)
	}
}

func validateStatic(c *config.Node, fail func(string, ...any)) {
	for _, r := range c.Get("routing-options").Entries("static") {
		where := "routing-options static " + r.Key
		v4 := netip.MustParsePrefix(r.Key).Addr().Is4()
		backups := r.Entries("backup")
		if len(backups) == 0 || targets(r) > 0 || r.Has("check") {
			validateTarget(r, v4, where, fail)
			validateCheck(c, r, v4, where, fail)
		}
		for _, b := range backups {
			validateTarget(b, v4, where+" backup "+b.Key, fail)
			validateCheck(c, b, v4, where+" backup "+b.Key, fail)
		}
	}
}

// targets counts the ways in which a static route or a backup says where
// packets go.
func targets(r *config.Node) (n int) {
	for _, b := range []bool{r.Has("next-hop") || r.Has("interface"), r.Has("discard"), r.Has("reject")} {
		if b {
			n++
		}
	}
	return n
}

func validateTarget(r *config.Node, v4 bool, where string, fail func(string, ...any)) {
	if targets(r) != 1 {
		fail("%s: needs exactly one of next-hop/interface, discard or reject", where)
	}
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

func validateCheck(c, r *config.Node, v4 bool, where string, fail func(string, ...any)) {
	check := r.Get("check")
	if check == nil {
		return
	}
	if !check.Has("enable") {
		fail("%s check: has no effect without enable", where)
	}
	hops, dev, address := r.Strs("next-hop"), r.Str("interface"), check.Str("address")
	switch {
	case r.Has("discard") || r.Has("reject"):
		fail("%s: there is no gateway to check", where)
		return
	case address == "" && len(hops) == 0:
		fail("%s check: needs an address, as there is no next-hop", where)
		return
	case address == "":
		return
	case len(hops) > 1:
		fail("%s check: an address works with a single next-hop only", where)
		return
	}
	a := netip.MustParseAddr(address)
	if a.Is4() != v4 {
		fail("%s check: address %s has another address family", where, address)
		return
	}
	if len(hops) == 0 {
		return // bound to the interface
	}
	// Otherwise pings would go through the backup and find the host there, so
	// that the router changes between the two for ever.
	host := netip.PrefixFrom(a, a.BitLen()).String()
	own := c.Get("routing-options").Entry("static", host)
	if own == nil || !slices.Equal(own.Strs("next-hop"), hops) || own.Str("interface") != dev || len(own.Entries("backup")) > 0 {
		way := "next-hop " + hops[0]
		if dev != "" {
			way += " and interface " + dev
		}
		fail("%s check: address %s needs a static route %s of its own with %s and without backup, so that pings always take this way", where, address, host, way)
	}
}

// members returns the neighbors and listening ranges of a group.
func members(group *config.Node) []*config.Node {
	return append(group.Entries("neighbor"), group.Entries("listen-range")...)
}

// Place is where a BGP session is in the configuration.
type Place struct {
	Group    string // empty if the configuration does not have the session any more
	Disabled bool
}

// Places returns a function that finds sessions in a configuration. It is for all of them: the
// configuration is read only once.
func Places(c *config.Node) func(*bird.Session) Place {
	type address struct {
		instance string
		netip.Addr
	}
	type listening struct {
		instance, prefix string
		Place
	}
	known, ranges := map[address]Place{}, []listening{}
	for _, i := range vrf.All(c) {
		for _, g := range i.Node.Get("protocols", "bgp").Entries("group") {
			for _, n := range members(g) {
				p, s := Place{g.Key, n.Has("disable")}, session{group: g, neighbor: n}
				if s.ranged() {
					ranges = append(ranges, listening{i.Name, n.Key, p})
				} else {
					known[address{i.Name, s.zoned()}] = p
				}
			}
		}
	}
	return func(s *bird.Session) Place {
		a, _ := netip.ParseAddr(s.Neighbor)
		if p, ok := known[address{s.Instance, a}]; ok {
			return p
		}
		for _, r := range ranges {
			if s.Of(r.instance, r.prefix) {
				return r.Place
			}
		}
		return Place{}
	}
}

// Peers returns where the BGP neighbors of an instance connect from.
func Peers(i vrf.Instance) (out []netip.Prefix) {
	for _, g := range i.Node.Get("protocols", "bgp").Entries("group") {
		for _, n := range members(g) {
			if s := (session{group: g, neighbor: n}); s.ranged() {
				out = append(out, netip.MustParsePrefix(n.Key))
			} else {
				out = append(out, netip.PrefixFrom(s.addr(), s.addr().BitLen()))
			}
		}
	}
	return out
}

// UsesBFD tells whether a BGP session of the instance has BFD.
func UsesBFD(i vrf.Instance) bool {
	for _, g := range i.Node.Get("protocols", "bgp").Entries("group") {
		for _, n := range members(g) {
			if (session{group: g, neighbor: n}).has("bfd") {
				return true
			}
		}
	}
	return false
}

// instance is a routing instance within a configuration.
type instance struct {
	vrf.Instance
	root *config.Node
}

func instances(root *config.Node) (out []instance) {
	for _, i := range vrf.All(root) {
		out = append(out, instance{i, root})
	}
	return out
}

// option returns one of the routing-options. Those of the default instance
// apply to all that have none of their own.
func (i instance) option(name string) string {
	return cmp.Or(i.Node.Get("routing-options").Str(name), i.root.Get("routing-options").Str(name))
}

// env returns the values of variables where there is no neighbor.
func (i instance) env() map[string]string {
	env := globals(i.root)
	env["local-as"], env["peer-as"], env["peer-address"] = i.option("autonomous-system"), "0", "0.0.0.0"
	return env
}

// session looks up settings of a neighbor, falling back to its group.
type session struct {
	instance
	group, neighbor *config.Node
}

func (s session) ranged() bool { return s.neighbor.Schema.Name == "listen-range" }

// addr is the address of the neighbor, or the first one of the range.
func (s session) addr() netip.Addr {
	if s.ranged() {
		return netip.MustParsePrefix(s.neighbor.Key).Addr()
	}
	return netip.MustParseAddr(s.neighbor.Key).WithZone("")
}

// link is the interface of a link-local neighbor.
func (s session) link() string {
	if _, name, ok := strings.Cut(s.neighbor.Key, "%"); ok {
		return name
	}
	return s.neighbor.Str("interface")
}

// zoned is the address with the interface, if it has one.
func (s session) zoned() netip.Addr { return s.addr().WithZone(s.link()) }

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

// source returns the address the session comes from, or nothing if the kernel
// selects it. What the neighbor has goes before what the group has.
func (s session) source() string {
	for _, n := range []*config.Node{s.neighbor, s.group} {
		if a := n.Str("local-address"); a != "" {
			return a
		}
		name := n.Str("local-interface")
		if name == "" {
			continue
		}
		if vrf.Of(s.root, name) != s.Name {
			return ""
		}
		family := map[bool]string{true: "inet", false: "inet6"}[s.addr().Is4()]
		for _, e := range interfaces.Find(s.root, name).Entry("family", family).Entries("address") {
			if a := netip.MustParsePrefix(e.Key).Addr(); !a.IsLinkLocalUnicast() || s.addr().IsLinkLocalUnicast() {
				return a.String()
			}
		}
		return ""
	}
	return ""
}

// env returns the variables that every policy of the session can use.
func (s session) env() map[string]string {
	own := s.option("autonomous-system")
	peer := s.str("peer-as")
	if s.internal() {
		peer = own
	}
	env := globals(s.root)
	env["local-as"], env["peer-as"], env["peer-address"] = cmp.Or(s.str("local-as"), own), cmp.Or(peer, "0"), s.addr().String()
	return env
}

// family has the settings of an address family: those of the neighbor, and what
// it leaves out from the group.
type family struct{ own, group *config.Node }

func (f family) str(name string) string { return cmp.Or(f.own.Str(name), f.group.Str(name)) }
func (f family) has(name string) bool   { return f.own.Has(name) || f.group.Has(name) }

// families returns the exchanged families and their settings.
func (s session) families() (names []string, settings map[string]family) {
	settings = map[string]family{}
	entries := s.neighbor.Entries("family")
	if len(entries) == 0 {
		entries = s.group.Entries("family")
	}
	for _, f := range entries {
		names = append(names, f.Key)
		settings[f.Key] = family{s.neighbor.Entry("family", f.Key), s.group.Entry("family", f.Key)}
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
