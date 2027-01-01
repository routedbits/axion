package routing

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/schema"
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

// maintained is what maintenance means for a session.
type maintained struct {
	router, neighbor bool // is taken out of service
	shutdown         bool
	keep             bool // what is received
}

func (c *compiler) maintained(s session) (m maintained) {
	for _, w := range c.work {
		switch w.Target {
		case maintenance.Target{}:
			m.router = true
		case s.target():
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
	m := c.maintained(s)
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
