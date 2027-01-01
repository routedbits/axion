package firewall

import (
	"fmt"
	"github.com/routedbits/axion/internal/features/nat"
	"github.com/routedbits/axion/internal/nft"
	"net/netip"
	"slices"
	"strings"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/dhcprelay"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/prefixlist"
	"github.com/routedbits/axion/internal/features/routing"
	"github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/features/telemetry"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/vrf"
)

// Control plane protection limits what reaches the router itself, so that a
// flood cannot take the CPU away from BGP. It runs before the input filter and
// needs no configuration: who may speak BGP or BFD is known from the
// neighbors. Traffic that only passes through is not affected.

// ControlPlane is the filter name under which the counters appear.
const ControlPlane = "control-plane"

// bfdPorts are those for one hop, echo and several hops.
const bfdPorts = "udp dport { 3784, 3785, 4784 }"

// Default limits in packets per second.
const (
	icmpRate       = 200
	neighborRate   = 1000 // neighbor discovery
	dhcpRate       = 200  // of hosts that want an address
	managementRate = 20   // new connections per source
	otherRate      = 2000
)

func controlPlaneSchema() *schema.Node {
	rate := func(name, help string, def int) *schema.Node {
		return &schema.Node{Name: name, Help: fmt.Sprintf("%s (default: %d)", help, def), Kind: schema.Leaf, Type: schema.Uint(1, 10000000)}
	}
	return &schema.Node{Name: ControlPlane, Help: "Protection of the router itself against floods", Children: []*schema.Node{
		{Name: "disable", Help: "Turn the protection off", Kind: schema.Flag},
		rate("icmp-rate", "ICMP packets per second", icmpRate),
		rate("management-rate", "New API connections per second and source", managementRate),
		rate("other-rate", "Packets per second that belong to no known service", otherRate),
	}}
}

// renderControlPlane writes the counters and the chain, and lists what drops
// packets.
func renderControlPlane(counters, chains *strings.Builder, root *config.Node) (terms []Term) {
	cp := root.Get("firewall", ControlPlane)
	if cp.Has("disable") {
		return nil
	}
	rule := func(format string, a ...any) {
		chains.WriteString("\t\t" + strings.TrimSpace(fmt.Sprintf(format, a...)) + "\n")
	}
	drop := func(match, name string, limit int) {
		terms = append(terms, Term{Name: name, Action: "discard", Limit: limit})
		fmt.Fprintf(counters, "\tcounter %s { }\n", counterName(ControlPlane, name))
		rule("%s counter name %s drop", match, counterName(ControlPlane, name))
	}
	police := func(match, name string, rate int) {
		rule("%s limit rate %d/second burst %d packets accept", match, rate, rate)
		drop(match, name, rate)
	}

	// A source is remembered just longer than its limit needs, so that many of
	// them do not fill the set.
	fmt.Fprintf(counters, "\tset management4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 2s; }\n")
	fmt.Fprintf(counters, "\tset management6 { type ipv6_addr; size 65535; flags dynamic,timeout; timeout 2s; }\n")
	fmt.Fprintf(chains, "\tchain control_plane {\n\t\ttype filter hook input priority filter - 10; policy accept;\n")
	rule("iif lo accept")

	for _, i := range vrf.All(root) {
		// Packets of an instance arrive from its device.
		in := fmt.Sprintf("iifname != %q ", vrf.Pattern)
		if i.Name != "" {
			in = fmt.Sprintf("iifname %q ", vrf.Device(i.Name))
		}
		for _, v4 := range []bool{true, false} {
			// The same list the sessions are made from, including listening ranges.
			if nets := prefixlist.Family(routing.Peers(i), v4); len(nets) > 0 {
				from := in + familyMatch(v4)
				if nets[0].Bits() > 0 { // else everyone may connect
					from = in + map[bool]string{true: "ip", false: "ip6"}[v4] + " saddr " + nft.Prefixes(nets)
				}
				rule("%s tcp dport 179 accept", from)
				rule("%s %s accept", from, bfdPorts)
			}
		}
	}
	// Before the connections below: to the kernel, a host that got an answer has one.
	relayed := false
	for _, v6 := range []bool{false, true} {
		to, source := " udp dport 67", "ip saddr "
		if v6 {
			to, source = " udp dport 547", "ip6 saddr "
		}
		for _, name := range dhcprelay.Interfaces(root, v6) { // a flood on one leaves the others alone
			for _, match := range incoming(root, []string{name}) {
				// Servers may be there, too, and hosts must not use up their share.
				for _, match := range []string{match + " " + source + addresses(dhcprelay.Servers(root, v6)) + to, match + to} {
					rule("%s limit rate %d/second burst %d packets accept", match, dhcpRate, dhcpRate)
					if !relayed {
						drop(match, "dhcp-relay", dhcpRate)
					} else {
						rule("%s counter name %s drop", match, counterName(ControlPlane, "dhcp-relay"))
					}
					relayed = true
				}
			}
		}
	}
	// Connections of the router's own, such as downloads. Dropped packets
	// leave no trace in the connection table, so a flood cannot fill it.
	rule("meta l4proto { tcp, udp } ct state established accept")
	// Answers to its own pings, or a flood of pings would make gateways look
	// dead. Not everything that is established: that includes a flood itself.
	rule("icmp type echo-reply ct state established accept")
	rule("icmpv6 type echo-reply ct state established accept")
	for _, c := range interfaces.Clients(root) {
		if c.V6 { // the answer to a multicast request does not count as established
			rule("udp sport 547 udp dport 546 accept")
			break
		}
	}
	drop("tcp dport 179", "bgp-unknown-neighbor", 0)
	drop(bfdPorts, "bfd-unknown-neighbor", 0)
	// These only count from the same network, which nobody else can pretend: a
	// router on the way would have lowered the hop limit. Others must not use
	// up the rate.
	const nd = "icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect }"
	drop(nd+" ip6 hoplimit != 255", "neighbor-discovery-from-afar", 0)
	police(nd, "neighbor-discovery", neighborRate)
	police("meta l4proto { icmp, icmpv6 }", "icmp", cp.Int("icmp-rate", icmpRate))

	var ports []string
	for _, w := range root.Entries("interfaces") {
		if p := w.Get("wireguard").Str("listen-port"); p != "" {
			ports = append(ports, p)
		}
	}
	if len(ports) > 0 {
		// WireGuard protects itself, and whole networks may be behind it.
		rule("udp dport %s accept", nft.Ports(ports))
	}
	if carriers := carrierMatches(root); len(carriers) > 0 {
		for _, match := range carriers {
			rule("%s accept", match)
		}
		drop("meta l4proto { gre, 4, 41 }", "tunnel-unknown-peer", 0)
	}
	if services := append(system.Ports(root), telemetry.Ports(root)...); len(services) > 0 {
		match := "tcp dport " + nft.Ports(services) + " tcp flags & (syn | ack) == syn"
		n := cp.Int("management-rate", managementRate)
		for _, f := range [][2]string{{"4", "ip saddr"}, {"6", "ip6 saddr & ffff:ffff:ffff:ffff::"}} {
			rule("%s add @management%s { %s limit rate %d/second burst %d packets } accept", match, f[0], f[1], n, n)
		}
		drop(match, "management", n)
		terms[len(terms)-1].PerSource = true
	}
	police("", "other", cp.Int("other-rate", otherRate))
	chains.WriteString("\t}\n")
	return terms
}

func addresses(l []netip.Addr) string {
	var nets []netip.Prefix
	for _, a := range l {
		nets = append(nets, netip.PrefixFrom(a, a.BitLen()))
	}
	return nft.Prefixes(nets)
}

// renderForwarding writes what concerns traffic that passes through.
func renderForwarding(chains *strings.Builder, root *config.Node) {
	fw := root.Get("firewall")
	if v := fw.Strs("clamp-mss"); len(v) > 0 {
		fmt.Fprintf(chains, "\tchain clamp_mss {\n\t\ttype filter hook forward priority mangle; policy accept;\n")
		for _, match := range append(incoming(root, v), "oifname "+nft.Set(v)) {
			fmt.Fprintf(chains, "\t\t%s tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu\n", match)
		}
		chains.WriteString("\t}\n")
	}
	// The connection table is the first thing to fill up in a flood. Packets
	// that pass through stay out of it unless a filter looks at their state.
	usesState := func(hook string) bool {
		for _, t := range fw.Entry("filter", fw.Str(hook)).Entries("term") {
			if t.Get("from").Has("state") {
				return true
			}
		}
		return false
	}
	// Only the first fragment of a packet has ports, and the others would pass a limit that
	// asks for them. The kernel joins them for whatever looks at a state.
	whole := slices.ContainsFunc([]string{"input", "forward"}, func(hook string) bool {
		return slices.ContainsFunc(fw.Entry("filter", fw.Str(hook)).Entries("term"), func(t *config.Node) bool {
			return t.Get("then").Has("maximum-rate") && count(t.Get("from"), "source-port", "destination-port") > 0
		})
	})
	if whole {
		chains.WriteString("\tchain whole_packets { # nothing has to come here\n\t\tct state new\n\t}\n")
	}
	// NAT needs it too, but says for which packets.
	local := !fw.Get(ControlPlane).Has("disable") || usesState("input") || usesState("output") || usesInstance(root)
	if whole && !local && !usesState("forward") && len(nat.Tracked(root)) == 0 { // nothing needs a state
		// Docker translates addresses on the loopback interface of a container, to answer DNS.
		for _, hook := range [][2]string{{"prerouting", "iif"}, {"output", "oif"}} {
			fmt.Fprintf(chains, "\tchain untracked_%s {\n\t\ttype filter hook %[1]s priority raw; policy accept;\n\t\t%s lo accept\n\t\tnotrack\n\t}\n", hook[0], hook[1])
		}
	} else if (local || whole) && !usesState("forward") {
		chains.WriteString("\tchain untracked {\n\t\ttype filter hook prerouting priority raw; policy accept;\n")
		// Older kernels do not see that an address in an instance is local
		// unless they are asked about the interface.
		for _, match := range append(nat.Tracked(root), "fib daddr . iif type local") {
			fmt.Fprintf(chains, "\t\t%s accept\n", match)
		}
		chains.WriteString("\t\tfib daddr type != { local, broadcast, multicast } notrack\n\t}\n")
	}
}
