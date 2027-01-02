package firewall

import (
	"fmt"
	"github.com/routedbits/axion/internal/features/nat"
	"github.com/routedbits/axion/internal/features/nat64"
	"github.com/routedbits/axion/internal/nft"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/routedbits/axion/internal/config"
	dnsserver "github.com/routedbits/axion/internal/dns"
	"github.com/routedbits/axion/internal/features/dhcprelay"
	"github.com/routedbits/axion/internal/features/dns"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/prefixlist"
	"github.com/routedbits/axion/internal/features/routing"
	"github.com/routedbits/axion/internal/features/speedtest"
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

// SpeedTest is the same for the server for speed tests.
const SpeedTest = "speed-test"

// bfdPorts are those for one hop, echo and several hops.
const bfdPorts = "udp dport { 3784, 3785, 4784 }"

// Default limits in packets per second.
const (
	icmpRate       = 200
	neighborRate   = 1000 // neighbor discovery
	dhcpRate       = 200  // of hosts that want an address
	managementRate = 20   // new connections per source
	dnsRate        = 5000 // questions to DNS servers, which cost little
	otherRate      = 2000
)

func controlPlaneSchema() *schema.Node {
	rate := func(name, help string, def int) *schema.Node {
		return &schema.Node{Name: name, Help: fmt.Sprintf("%s (default: %d)", help, def), Kind: schema.Leaf, Type: schema.Uint(1, 10000000)}
	}
	return &schema.Node{Name: ControlPlane, Help: "Control plane protection, active by default", Children: []*schema.Node{
		{Name: "disable", Help: "Disable the control plane protection", Kind: schema.Flag},
		rate("arp-query-rate", "ARP requests per second for unknown hosts, for each network", queryRate),
		rate("icmp-rate", "ICMP packets per second to this router", icmpRate),
		rate("management-rate", "New SSH, API, and metrics connections per second and source", managementRate),
		rate("dns-rate", "Packets per second to the DNS servers of this router", dnsRate),
		rate("other-rate", "Other packets per second to this router", otherRate),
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
	if allowed, _ := speedServer(root); len(allowed) > 0 {
		for _, match := range allowed { // at full speed
			rule("%s accept", match)
		}
	}
	// Before connections, as those over TCP count, too.
	for i, match := range questions(root, "daddr", "th dport") {
		n := cp.Int("dns-rate", dnsRate)
		if match = "meta l4proto { tcp, udp } " + match; i == 0 {
			police(match, "dns", n)
			continue
		}
		rule("%s limit rate %d/second burst %d packets accept", match, n, n)
		rule("%s counter name %s drop", match, counterName(ControlPlane, "dns"))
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
	const (
		questions = "icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-redirect }"
		answers   = "icmpv6 type { nd-router-advert, nd-neighbor-advert }"
		nd        = "icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect }"
	)
	drop(nd+" ip6 hoplimit != 255", "neighbor-discovery-from-afar", 0)
	// A flood of questions must not use up the rate of the answers that the router waits for.
	rule("%s limit rate %d/second burst %d packets accept", answers, neighborRate, neighborRate)
	police(questions, "neighbor-discovery", neighborRate)
	rule("%s counter name %s drop", answers, counterName(ControlPlane, "neighbor-discovery"))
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
	carriers, sessions := carrierMatches(root), frameMatches(root)
	for _, match := range slices.Concat(carriers, sessions) {
		rule("%s accept", match)
	}
	switch {
	case len(carriers) > 0 && len(sessions) > 0:
		drop("meta l4proto { gre, 4, 41, 115 }", "tunnel-unknown-peer", 0)
	case len(carriers) > 0:
		drop("meta l4proto { gre, 4, 41 }", "tunnel-unknown-peer", 0)
	case len(sessions) > 0:
		drop("meta l4proto 115", "tunnel-unknown-peer", 0)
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

// speedServer returns conditions for packets to the server for speed tests from those who
// may use it, and for all packets to it.
func speedServer(root *config.Node) (allowed []string, all string) {
	o := speedtest.Options(root)
	if o == nil {
		return nil, ""
	}
	all = fmt.Sprintf("meta l4proto { tcp, udp } th dport %d", o.Port)
	in := fmt.Sprintf("iifname != %q ", vrf.Pattern)
	if o.Instance != "" {
		in = fmt.Sprintf("iifname %q ", vrf.Device(o.Instance))
	}
	for _, v4 := range []bool{true, false} {
		if nets := prefixlist.Family(speedtest.Allowed(root), v4); len(nets) > 0 {
			family := map[bool]string{true: "ip", false: "ip6"}[v4]
			allowed = append(allowed, fmt.Sprintf("%s%s saddr %s %s", in, family, nft.Prefixes(nets), all))
		}
	}
	return allowed, all
}

// renderSpeedServer keeps everybody else away from the server, also without the control
// plane protection. What it accepts still passes the chains that follow.
func renderSpeedServer(counters, chains *strings.Builder, root *config.Node) []Term {
	allowed, all := speedServer(root)
	if all == "" {
		return nil
	}
	const name = "not-allowed"
	fmt.Fprintf(counters, "\tcounter %s { }\n", counterName(SpeedTest, name))
	fmt.Fprintf(chains, "\tchain speed_test {\n\t\ttype filter hook input priority filter - 11; policy accept;\n\t\tiif lo accept\n"+
		// See renderTunnels: the protocol could hide behind more headers.
		"\t\tfrag nexthdr { 0, 43, 44, 51, 60, 135 } drop\n")
	for _, match := range allowed {
		fmt.Fprintf(chains, "\t\t%s accept\n", match)
	}
	fmt.Fprintf(chains, "\t\t%s counter name %s drop\n\t}\n", all, counterName(SpeedTest, name))
	return []Term{{Name: name, Action: "discard"}}
}

// questions returns conditions, one for each address family, for packets to the DNS
// servers of this router, or for their answers.
func questions(root *config.Node, address, port string) []string {
	return packetsOf(dns.Servers(root), address, port)
}

func packetsOf(servers []dnsserver.Server, address, port string) (out []string) {
	var nets []netip.Prefix
	for _, s := range servers {
		for _, a := range slices.Concat(s.Addresses, s.Service) {
			nets = append(nets, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	for _, v4 := range []bool{true, false} {
		if l := prefixlist.Family(nets, v4); len(l) > 0 {
			out = append(out, fmt.Sprintf("%s %s %s %s 53", map[bool]string{true: "ip", false: "ip6"}[v4], address, nft.Prefixes(l), port))
		}
	}
	return out
}

// arriving returns conditions for questions that one of the servers here will get. Others
// may have the same address: in another instance, or, if the server here does not answer,
// on another router.
func arriving(root *config.Node) (out []string) {
	instances := vrf.All(root)
	others := []string{strconv.Quote(vrf.Pattern)}
	for _, i := range instances[1:] {
		for _, name := range i.Node.Strs("interface") {
			others = append(others, strconv.Quote(name))
		}
	}
	for _, i := range instances {
		var in string
		switch {
		case i.Name != "":
			// They pass the interface first, and then the device of the instance.
			in = "iifname " + nft.Set(append([]string{strconv.Quote(vrf.Device(i.Name))}, i.Node.Strs("interface")...)) + " "
		case len(instances) > 1:
			in = "iifname != " + nft.Set(others) + " "
		}
		for _, m := range packetsOf(slices.DeleteFunc(dns.Servers(root), func(s dnsserver.Server) bool { return s.Instance != i.Name }), "daddr", "udp dport") {
			// Not "daddr . iif": an address may be on any interface, and that of a service
			// is never on the one where the question arrives. Older kernels look for it in
			// the default instance only. Images have a newer one, and containers have no
			// servers in others.
			out = append(out, in+m+" fib daddr type local")
		}
	}
	return out
}

func addresses(l []netip.Addr) string {
	var nets []netip.Prefix
	for _, a := range l {
		nets = append(nets, netip.PrefixFrom(a, a.BitLen()))
	}
	return nft.Prefixes(nets)
}

// tracked returns conditions for packets that are translated.
func tracked(root *config.Node) []string { return append(nat.Tracked(root), nat64.Tracked(root)...) }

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
	usesState := func(hook string, except ...string) bool {
		for _, t := range fw.Entry("filter", fw.Str(hook)).Entries("term") {
			for _, s := range t.Get("from").Strs("state") {
				if !slices.Contains(except, s) {
					return true
				}
			}
		}
		return false
	}
	// Questions to a DNS server come from everywhere, and each would be a connection of its
	// own. They are never an answer to something, so it does not matter if a filter for
	// them asks for that. One for what the router sends may look for the answers.
	if q := arriving(root); len(q) > 0 && !usesState("input", "established", "related") && !usesState("output") {
		for _, c := range []struct {
			name, hook string
			match      []string
		}{{"questions", "prerouting", q}, {"answers", "output", questions(root, "saddr", "udp sport")}} {
			fmt.Fprintf(chains, "\tchain untracked_%s {\n\t\ttype filter hook %s priority raw; policy accept;\n", c.name, c.hook)
			for _, match := range c.match {
				fmt.Fprintf(chains, "\t\t%s notrack\n", match)
			}
			chains.WriteString("\t}\n")
		}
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
	if whole && !local && !usesState("forward") && len(tracked(root)) == 0 { // nothing needs a state
		// Docker translates addresses on the loopback interface of a container, to answer DNS.
		for _, hook := range [][2]string{{"prerouting", "iif"}, {"output", "oif"}} {
			fmt.Fprintf(chains, "\tchain untracked_%s {\n\t\ttype filter hook %[1]s priority raw; policy accept;\n\t\t%s lo accept\n\t\tnotrack\n\t}\n", hook[0], hook[1])
		}
	} else if (local || whole) && !usesState("forward") {
		chains.WriteString("\tchain untracked {\n\t\ttype filter hook prerouting priority raw; policy accept;\n")
		// Older kernels do not see that an address in an instance is local
		// unless they are asked about the interface.
		for _, match := range append(tracked(root), "fib daddr . iif type local") {
			fmt.Fprintf(chains, "\t\t%s accept\n", match)
		}
		chains.WriteString("\t\tfib daddr type != { local, broadcast, multicast } notrack\n\t}\n")
	}
}
