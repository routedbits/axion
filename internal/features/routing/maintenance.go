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
	return err == nil && t.Instance == s.Name && netip.MustParsePrefix(s.neighbor.Key).Contains(a)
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

// drain returns what is done with accepted routes while traffic is moved away.
func (c *compiler) drain(s session, dir string, env map[string]string) (out string) {
	m := c.maintained(s)
	if !m.router && !m.neighbor || dir == "import" && m.keep {
		return ""
	}
	if own := s.maintenance(dir); len(own) > 0 {
		for _, p := range own {
			out += c.compile(p, env, func(string, ...any) {}) + "(); " // validated before
		}
		return out
	}
	const avoid, tell = "bgp_local_pref = 0; ", "bgp_community.add((65535,0)); "
	switch {
	case dir == "import" && (m.neighbor || !s.internal()):
		return avoid
	case dir == "import":
		return "" // the way through other routers of the AS is the one to use
	case !s.internal():
		return tell
	case m.neighbor || s.has("next-hop-self"):
		return tell + avoid
	}
	// Others reach what was learned from them directly, and the rest of what is from BGP has
	// its preference from the import.
	return "if source != RTS_BGP then { " + tell + avoid + "} "
}
