// Package dhcprelay configures the relay between hosts and DHCP servers on other networks.
package dhcprelay

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/dhcprelay"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/vrf"
)

// Feature implements engine.Feature.
type Feature struct {
	Configure func([]dhcprelay.Relay)
}

const (
	name       = "dhcp-relay"
	maxServers = 8
)

var broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// Name implements engine.Feature.
func (Feature) Name() string { return name }

// Schema implements engine.Feature.
func (Feature) Schema() []*schema.Node {
	instance := vrf.Selector()
	instance.Help = "Routing instance of the servers. Default: that of the interface"
	return []*schema.Node{schema.NewContainer("protocols", "Routing protocols",
		schema.NewContainer(name, "Pass DHCP messages between hosts and servers on other networks",
			schema.NewList("interface", "ethN, bondN, bridgeN, l2tpN, vxlanN or a unit of them, where the hosts are", interfaces.NameType,
				schema.NewLeafList("server", "Address of a DHCP server. All of them are asked, those with an IPv6 address for DHCPv6", schema.Address),
				instance,
				schema.NewLeafList("local-address", "Address of this router that servers answer to, one per family. Default: that of the interface", schema.Address))))}
}

func relays(c *config.Node) []*config.Node { return c.Get("protocols", name).Entries("interface") }

// Interfaces lists where hosts ask, for one family.
func Interfaces(c *config.Node, v6 bool) (out []string) {
	for _, i := range relays(c) {
		if len(servers(i, v6)) > 0 {
			out = append(out, i.Key)
		}
	}
	return out
}

// Uses tells whether hosts or servers are in a routing instance, for one family.
func Uses(c *config.Node, instance string, v6 bool) bool {
	return slices.ContainsFunc(relays(c), func(i *config.Node) bool {
		hosts, others := instances(c, i)
		return len(servers(i, v6)) > 0 && (hosts == instance || others == instance)
	})
}

// Servers lists all servers of one family, in order.
func Servers(c *config.Node, v6 bool) (out []netip.Addr) {
	for _, i := range relays(c) {
		out = append(out, servers(i, v6)...)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}

// own lists the addresses of this router in an instance, and tells whether these are all,
// as others come from DHCP or router advertisements.
func own(c *config.Node, instance string) (out []netip.Addr, all bool) {
	all = true
	for _, i := range interfaces.List(c) {
		if vrf.Of(c, i.Name) != instance {
			continue
		}
		for _, f := range i.Entries("family") {
			all = all && !f.Has("dhcp") && !f.Has("autoconf")
			for _, a := range f.Entries("address") {
				if ip := netip.MustParsePrefix(a.Key).Addr(); !ip.IsLinkLocalUnicast() {
					out = append(out, ip)
				}
			}
		}
	}
	return out, all
}

func servers(i *config.Node, v6 bool) (out []netip.Addr) {
	for _, s := range i.Strs("server") {
		if a := netip.MustParseAddr(s); a.Is6() == v6 {
			out = append(out, a)
		}
	}
	return out
}

// network is the first address of an interface that others can reach.
func network(c *config.Node, ifname string, v6 bool) netip.Addr {
	family := map[bool]string{false: "inet", true: "inet6"}[v6]
	for _, a := range interfaces.Find(c, ifname).Entry("family", family).Entries("address") {
		if ip := netip.MustParsePrefix(a.Key).Addr(); !ip.IsLinkLocalUnicast() {
			return ip
		}
	}
	return netip.Addr{}
}

// instances returns that of the hosts and that of the servers.
func instances(c, i *config.Node) (hosts, servers string) {
	hosts = vrf.Of(c, i.Key)
	if i.Has("routing-instance") {
		return hosts, vrf.Selected(i)
	}
	return hosts, hosts
}

func local(i *config.Node, v6 bool) netip.Addr {
	for _, s := range i.Strs("local-address") {
		if a := netip.MustParseAddr(s); a.Is6() == v6 {
			return a
		}
	}
	return netip.Addr{}
}

// Validate implements engine.Feature.
func (Feature) Validate(c *config.Node) []error {
	var errs []error
	for _, i := range relays(c) {
		fail := func(format string, a ...any) {
			errs = append(errs, fmt.Errorf("protocols "+name+" interface "+i.Key+": "+format, a...))
		}
		if !interfaces.HasHosts(i.Key) {
			fail("only ethN, bondN, bridgeN, l2tpN, vxlanN and their units have hosts that ask")
			continue
		}
		if interfaces.Find(c, i.Key) == nil {
			fail("the interface is not configured")
			continue
		}
		if n := len(i.Strs("server")); n == 0 || n > maxServers {
			fail("needs 1 to %d servers", maxServers)
		}
		for _, field := range []string{"server", "local-address"} {
			for _, s := range i.Strs(field) {
				if a := netip.MustParseAddr(s); a.IsUnspecified() || a == broadcast || a.IsMulticast() || a.IsLoopback() || a.IsLinkLocalUnicast() {
					fail("%s %s: has to be an address that routers can reach", field, s)
				}
			}
		}
		hosts, others := instances(c, i)
		addresses, all := own(c, others)
		for _, s := range i.Strs("server") {
			if slices.Contains(addresses, netip.MustParseAddr(s)) {
				fail("server %s: is an address of this router", s)
			}
		}
		for _, v6 := range []bool{false, true} {
			kind, count := map[bool]string{false: "IPv4", true: "IPv6"}[v6], 0
			for _, s := range i.Strs("local-address") {
				a := netip.MustParseAddr(s)
				if a.Is6() != v6 {
					continue
				}
				if count++; len(servers(i, v6)) == 0 {
					fail("local-address %s: there is no %s server", s, kind)
				} else if all && !slices.Contains(addresses, a) {
					fail("local-address %s: no interface in the routing instance %s of the servers has it", s, cmp.Or(others, vrf.Default))
				}
			}
			if count > 1 {
				fail("local-address: only one per address family")
			}
			if len(servers(i, v6)) == 0 {
				continue
			}
			if !network(c, i.Key, v6).IsValid() {
				fail("needs an %s address on the interface, which tells servers the network of the hosts", kind)
			}
			if hosts != others && count == 0 {
				fail("needs an %s local-address, as servers in another routing instance cannot answer to that of the interface", kind)
			}
		}
	}
	return errs
}

// Check implements engine.Feature.
func (Feature) Check(context.Context, *config.Node) error { return nil }

// Apply implements engine.Feature.
func (f Feature) Apply(_ context.Context, c *config.Node) error {
	var out []dhcprelay.Relay
	for _, i := range relays(c) {
		inside, instance := instances(c, i)
		for _, v6 := range []bool{false, true} {
			l := servers(i, v6)
			if len(l) == 0 {
				continue
			}
			r := dhcprelay.Relay{Interface: i.Key, Inside: inside, Servers: l, Instance: instance, Network: network(c, i.Key, v6), Source: local(i, v6)}
			if !r.Source.IsValid() {
				r.Source = r.Network
			}
			out = append(out, r)
		}
	}
	f.Configure(out)
	return nil
}
