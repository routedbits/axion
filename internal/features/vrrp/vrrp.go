// Package vrrp configures addresses that this router shares with others.
package vrrp

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/vrf"
	"github.com/routedbits/axion/internal/vrrp"
)

// Feature implements engine.Feature.
type Feature struct {
	Configure func([]vrrp.Group)
	// Maintenance, if set, tells what is being taken out of service.
	Maintenance func() []maintenance.Work
}

const (
	name            = "vrrp"
	defaultPriority = 100
	defaultInterval = 1000 // ms
	maxAddresses    = 16
)

// Name implements engine.Feature.
func (Feature) Name() string { return name }

// Schema implements engine.Feature.
func (Feature) Schema() []*schema.Node {
	cost := func() *schema.Node {
		return schema.NewLeaf("priority-cost", "What the priority loses without it. Default: all but 1", schema.Uint(1, 253))
	}
	return []*schema.Node{schema.NewContainer("protocols", "Routing protocols",
		schema.NewContainer(name, "Share the address of a gateway with other routers, of which one has it (VRRP version 3). The routing instance is that of the interface",
			schema.NewList("interface", "ethN, bondN, bridgeN, l2tpN, vxlanN or a unit of them, where the hosts are", interfaces.NameType,
				schema.NewList("group", "Number that all routers with the same address use", schema.Uint(1, 255),
					schema.NewLeafList("virtual-address", "Shared address. With IPv6, one of them has to be link-local, such as fe80::1", schema.Address),
					schema.NewLeaf("priority", "The router with the highest one has the address. Default: 100", schema.Uint(1, 254)),
					schema.NewLeaf("advertise-interval", "Milliseconds between two messages, in steps of 10. Others take over after about three of them. Default: 1000", schema.Uint(100, 40000)),
					schema.NewFlag("no-preempt", "Do not take the address from a router with a lower priority that works"),
					schema.NewLeaf("preempt-delay", "Seconds to wait before that, for example until the routes are there. Default: 0", schema.Uint(1, 3600)),
					schema.NewContainer("track", "Lower the priority while something is missing",
						schema.NewList("interface", "An interface without a link", interfaces.NameType, cost()),
						schema.NewList("route", "A route to exactly this prefix, such as 0.0.0.0/0, in the routing instance of the interface", schema.Prefix, cost()))))))}
}

// Groups lists what is configured, IPv4 and IPv6 apart.
func Groups(c *config.Node) (out []vrrp.Group) {
	for _, i := range c.Get("protocols", name).Entries("interface") {
		for _, n := range i.Entries("group") {
			for _, v6 := range []bool{false, true} {
				g := vrrp.Group{
					Interface: i.Key, ID: uint8(number(n.Key)), V6: v6, Instance: vrf.Of(c, i.Key), Addresses: addresses(n, v6),
					Priority: uint8(n.Int("priority", defaultPriority)), Interval: time.Duration(n.Int("advertise-interval", defaultInterval)) * time.Millisecond,
					Preempt: !n.Has("no-preempt"), Delay: time.Duration(n.Int("preempt-delay", 0)) * time.Second,
				}
				if len(g.Addresses) == 0 {
					continue
				}
				for _, t := range n.Get("track").Entries("interface") {
					g.Track = append(g.Track, vrrp.Track{Interface: t.Key, Cost: t.Int("priority-cost", 0)})
				}
				for _, t := range n.Get("track").Entries("route") {
					g.Track = append(g.Track, vrrp.Track{Route: netip.MustParsePrefix(t.Key), Cost: t.Int("priority-cost", 0)})
				}
				out = append(out, g)
			}
		}
	}
	return out
}

func number(s string) (n int) {
	_, _ = fmt.Sscan(s, &n) // the schema knows that it is one
	return n
}

// addresses are in the order of the protocol, which wants a link-local one first.
func addresses(n *config.Node, v6 bool) (out []netip.Addr) {
	for _, s := range n.Strs("virtual-address") {
		if a := netip.MustParseAddr(s); a.Is6() == v6 {
			out = append(out, a)
		}
	}
	slices.SortStableFunc(out, func(x, y netip.Addr) int {
		switch {
		case x.IsLinkLocalUnicast() == y.IsLinkLocalUnicast():
			return 0
		case x.IsLinkLocalUnicast():
			return -1
		}
		return 1
	})
	return out
}

// Validate implements engine.Feature.
func (Feature) Validate(c *config.Node) []error {
	var errs []error
	for _, i := range c.Get("protocols", name).Entries("interface") {
		at := "protocols " + name + " interface " + i.Key
		if !interfaces.HasHosts(i.Key) {
			errs = append(errs, fmt.Errorf("%s: only ethN, bondN, bridgeN, l2tpN, vxlanN and their units have hosts with a gateway", at))
			continue
		}
		own := interfaces.Find(c, i.Key)
		if own == nil {
			errs = append(errs, fmt.Errorf("%s: the interface is not configured", at))
			continue
		}
		if len(i.Entries("group")) == 0 {
			errs = append(errs, fmt.Errorf("%s: needs a group", at))
		}
		if own.Entry("family", "inet").Has("dhcp") {
			errs = append(errs, fmt.Errorf("%s: the interface needs a fixed address, not one from DHCP", at))
		}
		used := map[netip.Addr]string{}
		for _, g := range i.Entries("group") {
			fail := func(format string, a ...any) {
				errs = append(errs, fmt.Errorf(at+" group "+g.Key+": "+format, a...))
			}
			if g.Int("advertise-interval", defaultInterval)%10 != 0 {
				fail("advertise-interval: only steps of 10 milliseconds fit into the messages")
			}
			if g.Has("no-preempt") && g.Has("preempt-delay") {
				fail("no-preempt and preempt-delay exclude each other")
			}
			if len(g.Strs("virtual-address")) == 0 {
				fail("needs a virtual-address")
			}
			for _, t := range g.Get("track").Entries("interface") {
				if interfaces.Find(c, t.Key) == nil {
					fail("track interface %s: is not configured", t.Key)
				}
			}
			for _, v6 := range []bool{false, true} {
				l := addresses(g, v6)
				if len(l) > maxAddresses {
					fail("at most %d addresses per family", maxAddresses)
				}
				if v6 && len(l) > 0 && !l[0].IsLinkLocalUnicast() {
					fail("the IPv6 addresses need a link-local one with them, such as fe80::1, as hosts use that of their router")
				}
				for _, a := range l {
					if o := used[a]; o != "" {
						fail("virtual-address %s: group %s has it as well", a, o)
					}
					used[a] = g.Key
					if why := unusable(c, own, i.Key, a); why != "" {
						fail("virtual-address %s: %s", a, why)
					}
				}
			}
		}
	}
	return errs
}

// unusable tells why an address cannot be shared on an interface.
func unusable(c, own *config.Node, ifname string, a netip.Addr) string {
	family := map[bool]string{false: "inet", true: "inet6"}[a.Is6()]
	if a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a.Zone() != "" {
		return "cannot be the address of a router"
	}
	if own.Entry("family", family) == nil {
		return "needs family " + family + " on the interface"
	}
	instance := vrf.Of(c, ifname)
	for _, i := range interfaces.List(c) {
		for _, x := range i.Entry("family", family).Entries("address") {
			if netip.MustParsePrefix(x.Key).Addr() != a || a.IsLinkLocalUnicast() && i.Name != ifname || vrf.Of(c, i.Name) != instance {
				continue
			}
			return "is the address of this router on " + i.Name + ". Each router needs one of its own besides the shared one"
		}
	}
	if a.Is6() && a.IsLinkLocalUnicast() {
		return ""
	}
	for _, x := range own.Entry("family", family).Entries("address") {
		p := netip.MustParsePrefix(x.Key)
		if !p.Contains(a) {
			continue
		}
		if a.Is4() && p.Bits() < 31 && (a == p.Masked().Addr() || a == last(p)) {
			return "is that of the network or its broadcast"
		}
		return ""
	}
	return "is not in the network of an address of the interface"
}

// last is the highest address of an IPv4 network.
func last(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	return netip.AddrFrom4(b)
}

// Check implements engine.Feature.
func (Feature) Check(context.Context, *config.Node) error { return nil }

// Apply implements engine.Feature.
func (f Feature) Apply(_ context.Context, c *config.Node) error {
	groups := Groups(c)
	if f.Maintenance != nil {
		for _, w := range f.Maintenance() {
			var over []string
			if w.Interface != "" {
				over = interfaces.Above(c, w.Interface)
			}
			for i := range groups {
				if w.Target == (maintenance.Target{}) || slices.Contains(over, groups[i].Interface) {
					groups[i].Draining = true
				}
			}
		}
	}
	f.Configure(groups)
	return nil
}
