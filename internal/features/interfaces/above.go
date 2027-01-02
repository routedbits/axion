package interfaces

import (
	"slices"
	"strings"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/vrf"
)

// Above returns an interface and what stops working with it: its units, the tunnels whose own
// packets have an address of it, and bridges without any other member, with everything above those.
func Above(c *config.Node, name string) []string {
	out, all := []string{name}, List(c)
	for n := 0; n < len(out); n++ {
		below := Interface{Node: Find(c, out[n])}
		for _, i := range all {
			if slices.Contains(out, i.Name) {
				continue
			}
			inside, outside := bridged(c, i, out)
			if i.card != nil && i.card.Key == out[n] || starts(c, i, out[n], below) || inside && !outside {
				out = append(out, i.Name)
			}
		}
	}
	return out
}

// Shared returns a bridge that has members both on an interface and elsewhere, or nothing.
func Shared(c *config.Node, name string) string {
	above := Above(c, name)
	for _, i := range List(c) {
		if inside, outside := bridged(c, i, above); inside && outside && !slices.Contains(above, i.Name) {
			return i.Name
		}
	}
	return ""
}

// bridged tells whether a bridge has members among these interfaces, and whether it has others.
// Those that are switched off carry nothing.
func bridged(c *config.Node, bridge Interface, names []string) (inside, outside bool) {
	for _, m := range bridge.Get("bridge").Entries("member") {
		card, _, _ := strings.Cut(m.Key, ".")
		if Find(c, m.Key).Has("disable") || c.Entry("interfaces", card).Has("disable") {
			continue
		}
		in := slices.Contains(names, m.Key)
		inside, outside = inside || in, outside || !in
	}
	return inside, outside
}

// starts tells whether the packets that carry a tunnel have an address of another interface.
func starts(c *config.Node, tunnel Interface, name string, below Interface) bool {
	for _, section := range []string{"wireguard", "tunnel", "l2tp", "vxlan"} {
		n := tunnel.Get(section)
		if n == nil {
			continue
		}
		o := outer(c, tunnel.Name, n)
		for _, a := range o.Sources {
			if hasAddress(below, a) && vrf.Of(c, name) == o.Instance {
				return true
			}
		}
	}
	return false
}

// Owner returns the bundle or bridge that an interface is a member of, or nothing.
func Owner(c *config.Node, name string) string {
	if o := members(c)[name]; o != "" {
		return o
	}
	return ports(c)[name]
}
