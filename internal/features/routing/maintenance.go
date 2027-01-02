package routing

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/gateway"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/vrf"
)

func maintenanceNode() *schema.Node {
	return box("maintenance", "What \"request maintenance start\" does with routes that the policies accept",
		calls("import", "Policies for received routes, instead of the local preference 0"),
		calls("export", "Policies for advertised routes, instead of the community graceful-shutdown (RFC 8326)"))
}

// maintenance returns the policies for a direction, from the closest place that has some.
func (s session) maintenance(dir string) []string {
	for _, n := range []*config.Node{s.neighbor, s.group, s.Node.Get("protocols", "bgp")} {
		if p := n.Get("maintenance").Strs(dir); len(p) > 0 {
			return p
		}
	}
	return nil
}

// target is what maintenance calls the neighbor.
func (s session) target() maintenance.Target {
	if s.ranged() {
		return maintenance.Target{Instance: s.Name, Neighbor: s.neighbor.Key}
	}
	return maintenance.Target{Instance: s.Name, Neighbor: s.zoned().String()}
}

// covers tells whether a session with an address belongs to this neighbor or range.
func (s session) covers(t maintenance.Target) bool {
	if !s.ranged() {
		return t == s.target()
	}
	a, err := netip.ParseAddr(t.Neighbor)
	return err == nil && t.Instance == s.Name && netip.MustParsePrefix(s.neighbor.Key).Contains(a.WithZone(""))
}

// MaintenanceTarget finds the neighbor or listen-range that somebody means.
func MaintenanceTarget(c *config.Node, t maintenance.Target) (maintenance.Target, error) {
	if t == (maintenance.Target{}) {
		return t, nil
	}
	if t.Interface != "" {
		return interfaceTarget(c, t)
	}
	if t.Neighbor == "" {
		return t, errors.New("give a neighbor of the routing instance")
	}
	a, _ := netip.ParseAddr(t.Neighbor)
	var found []maintenance.Target
	for _, i := range instances(c) {
		if i.Name != t.Instance {
			continue
		}
		for _, g := range i.Node.Get("protocols", "bgp").Entries("group") {
			for _, n := range members(g) {
				s := session{i, g, n}
				if x := s.target(); x == t || !s.ranged() && a.IsValid() && (a == s.zoned() || a == s.addr()) {
					found = append(found, x)
				}
			}
		}
	}
	switch len(found) {
	case 0:
		return t, fmt.Errorf("there is no BGP neighbor %q", t.Neighbor)
	case 1:
		return found[0], nil
	}
	return t, fmt.Errorf("there are several neighbors with the address %s, give the interface, such as %s", t.Neighbor, found[0].Neighbor)
}

func interfaceTarget(c *config.Node, t maintenance.Target) (maintenance.Target, error) {
	owner := interfaces.Owner(c, t.Interface)
	switch {
	case t.Neighbor != "":
		return t, errors.New("give a neighbor or an interface, not both")
	case owner != "":
		// To take a card out of a bundle turns it off, without a warning for the other side.
		return t, fmt.Errorf("%s is a member of %s, which has to be used instead", t.Interface, owner)
	case interfaces.Find(c, t.Interface) == nil:
		return t, fmt.Errorf("the interface %q is not configured", t.Interface)
	case t.Instance != "" && t.Instance != vrf.Of(c, t.Interface):
		return t, fmt.Errorf("%s is not in the routing instance %q", t.Interface, t.Instance)
	}
	if b := interfaces.Shared(c, t.Interface); b != "" {
		return t, fmt.Errorf("%s has members that are not on %s", b, t.Interface)
	}
	return maintenance.Target{Interface: t.Interface}, nil
}

// scope is what runs over an interface in maintenance.
type scope struct {
	interfaces []string
	networks   []network
}

type network struct {
	maintenance.Network
	instance string
}

func scopeOf(c *config.Node, w maintenance.Work) scope {
	x, off := scope{interfaces: interfaces.Above(c, w.Interface)}, []string{}
	for _, i := range interfaces.List(c) {
		if i.Disabled() {
			off = append(off, i.Name)
			continue
		}
		for _, f := range i.Entries("family") {
			for _, a := range f.Entries("address") {
				x.networks = append(x.networks, network{maintenance.Network{Interface: i.Name, Prefix: netip.MustParsePrefix(a.Key)}, vrf.Of(c, i.Name)})
			}
		}
	}
	for _, n := range w.Learned {
		if slices.Contains(off, n.Interface) {
			continue
		}
		x.networks = append(x.networks, network{n, vrf.Of(c, n.Interface)})
	}
	return x
}

// reaches tells whether the traffic to an address, or to all of a range, may directly leave
// through one of the interfaces. The smallest network that has it counts. If several interfaces
// are in that one, any of them may be used.
func (x scope) reaches(instance string, p netip.Prefix) bool {
	best, over := -1, false
	for _, n := range x.networks {
		if n.instance != instance {
			continue
		}
		mine := slices.Contains(x.interfaces, n.Interface)
		switch bits := n.Prefix.Bits(); {
		case bits > p.Bits() && p.Contains(n.Prefix.Addr()) && !mine:
			return false // a part of the range is elsewhere
		case bits > p.Bits() || !n.Prefix.Contains(p.Addr()) || bits < best:
		case bits > best:
			best, over = bits, mine
		default:
			over = over || mine
		}
	}
	return over
}

// has tells whether a session runs over the interface.
func (x scope) has(s session) bool {
	switch {
	case s.ranged():
		// Link-local ones may be on any interface.
		return !s.addr().IsLinkLocalUnicast() && x.reaches(s.Name, netip.MustParsePrefix(s.neighbor.Key))
	case s.link() != "":
		return slices.Contains(x.interfaces, s.link())
	}
	return x.reaches(s.Name, netip.PrefixFrom(s.addr(), s.addr().BitLen()))
}

// carries tells whether a static route uses the interface for a next hop, which may be missing.
func (x scope) carries(instance string, r *config.Node, hop string) bool {
	if name := r.Str("interface"); name != "" {
		return slices.Contains(x.interfaces, name)
	}
	a, err := netip.ParseAddr(hop)
	return err == nil && x.reaches(instance, netip.PrefixFrom(a, a.BitLen()))
}

// MaintenanceScope returns what runs over the interface of some work.
func MaintenanceScope(c *config.Node, w maintenance.Work) maintenance.Scope {
	return scopeOf(c, w).list(c)
}

func (x scope) list(c *config.Node) maintenance.Scope {
	out := maintenance.Scope{Interfaces: x.interfaces}
	eachCheck(c, func(i instance, r *config.Node, hop string, check gateway.Check) {
		if x.carries(i.Name, r, hop) && !slices.Contains(out.Gateways, check) {
			out.Gateways = append(out.Gateways, check)
		}
	})
	for _, i := range instances(c) {
		for _, g := range i.Node.Get("protocols", "bgp").Entries("group") {
			for _, n := range members(g) {
				if s := (session{i, g, n}); x.has(s) {
					out.Neighbors = append(out.Neighbors, s.target())
				}
			}
		}
	}
	return out
}

// MaintenanceImports returns the neighbors with their own policies for what is received.
func MaintenanceImports(c *config.Node) (out []maintenance.Target) {
	for _, i := range instances(c) {
		for _, g := range i.Node.Get("protocols", "bgp").Entries("group") {
			for _, n := range members(g) {
				if s := (session{i, g, n}); len(s.maintenance("import")) > 0 {
					out = append(out, s.target())
				}
			}
		}
	}
	return out
}

// scopes returns those of the work on interfaces, by its place.
func scopes(c *config.Node, work []maintenance.Work) map[int]scope {
	out := map[int]scope{}
	for n, w := range work {
		if w.Interface != "" {
			out[n] = scopeOf(c, w)
		}
	}
	return out
}

// drainedBy returns what runs over any of the interfaces.
func drainedBy(c *config.Node, work []maintenance.Work) (all maintenance.Scope) {
	for _, x := range scopes(c, work) {
		s := x.list(c)
		all.Interfaces, all.Neighbors, all.Gateways = append(all.Interfaces, s.Interfaces...), append(all.Neighbors, s.Neighbors...), append(all.Gateways, s.Gateways...)
	}
	return all
}

// maintained is what maintenance means for a session.
type maintained struct {
	router, neighbor bool // is taken out of service, the latter also with its interface
	shutdown         bool
	keep             bool // what is received
}

func (c *compiler) maintained(s session, dir string) (m maintained) {
	for n, w := range c.work {
		if w.Ending && dir == "import" {
			continue
		}
		x, over := c.scopes[n]
		switch {
		case w.Target == maintenance.Target{}:
			m.router = true
		case w.Target == s.target(), over && x.has(s):
			m.neighbor = true
		default:
			continue
		}
		m.shutdown = m.shutdown || w.Shutdown
		for _, k := range w.Kept {
			m.keep = m.keep || s.covers(k)
		}
	}
	return m
}

// preferences are for the local preference 0 of routes that are drained. Policies for routes from
// a table go on with the one from before, or they would suddenly let others through: many select the
// routes of customers or providers by their preference. These attributes stay in this router.
const preferences = `attribute int axion_preference; # before maintenance has changed it
attribute int axion_drained;
function axion_preferred(int lowest; int highest) -> bool
{
	if defined(axion_preference) then return axion_preference >= lowest && axion_preference <= highest;
	if defined(bgp_local_pref) then return bgp_local_pref >= lowest && bgp_local_pref <= highest;
	return false;
}
# before a policy sets another one
function axion_restore()
{
	if defined(axion_drained) && defined(axion_preference) then bgp_local_pref = axion_preference;
	unset(axion_preference);
}
function axion_remember()
{
	if defined(bgp_local_pref) && !defined(axion_preference) then axion_preference = bgp_local_pref;
}
function axion_drain()
{
	axion_remember();
	axion_drained = 1;
	bgp_local_pref = 0;
}`

// drain returns what is done with accepted routes while traffic is moved away. own are the calls
// of the policies for it.
func (c *compiler) drain(s session, dir, own string) string {
	m := c.maintained(s, dir)
	const avoid, tell = "bgp_local_pref = 0; ", "bgp_community.add((65535,0)); "
	switch {
	case dir == "import" && (!m.router && !m.neighbor || m.keep):
		return ""
	case dir == "import" && own != "":
		return "axion_remember(); " + own
	case dir == "import" && (m.neighbor || !s.internal()):
		return "axion_drain(); "
	case dir == "import":
		return "" // the way through other routers of the AS is the one to use
	case !m.router && !m.neighbor:
		if s.internal() && len(s.strs(dir)) > 0 {
			return c.stillDrained(avoid)
		}
		return ""
	case own != "" && s.internal():
		return c.stillDrained(avoid) + own // it may still choose another one
	case own != "":
		return own
	case !s.internal():
		return tell
	case m.neighbor || s.has("next-hop-self"):
		return tell + avoid
	}
	// Others reach directly what was learned from them.
	return "if source != RTS_BGP then { " + tell + avoid + "} " + c.stillDrained(avoid)
}

// stillDrained does something with routes that were drained when they came, whatever a policy did
// to their preference since.
func (c *compiler) stillDrained(what string) string {
	if len(c.work) == 0 {
		return ""
	}
	return "if defined(axion_drained) then { " + what + "} "
}

// passOn is for copies of routes in other instances.
func (c *compiler) passOn() string { return c.stillDrained("axion_drain(); ") }

// fromTable compiles policies for routes that are in a table, and what follows if they accept.
func (c *compiler) fromTable(policies []string, env map[string]string, last string) string {
	c.table = true
	defer func() { c.table = false }()
	out := c.calls(policies, env, "")
	if last != "" {
		out = c.calls(policies, env, last)
	}
	return out
}
