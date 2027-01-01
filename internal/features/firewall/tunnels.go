package firewall

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/dhcprelay"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/routing"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/vrf"
)

// usesInstance tells whether the packets that carry a tunnel have a routing
// instance.
func usesInstance(root *config.Node) bool {
	return slices.ContainsFunc(interfaces.Outers(root), func(o interfaces.Outer) bool { return o.Instance != "" })
}

// inDefault is on UDP connections of the router itself in the default instance.
const inDefault = "0x1"

// renderTunnels writes what the kernel cannot do for the packets that carry
// tunnels: set their source address, and accept them from one routing instance
// only. It does not depend on the protection of the control plane, which may be
// turned off.
func renderTunnels(chains *strings.Builder, root *config.Node) {
	var source strings.Builder
	tunnels := interfaces.Outers(root)
	for _, t := range tunnels {
		// Only these: if the packets go through another tunnel, the ones that
		// carry them there get a copy of the mark.
		for _, a := range t.Sources {
			fmt.Fprintf(&source, "\t\tmeta l4proto udp meta mark %#x %s saddr set %s\n", t.Mark(), map[bool]string{true: "ip", false: "ip6"}[a.Is4()], a)
		}
	}
	if source.Len() > 0 {
		// Before the connection table, so that answers belong to the connection.
		fmt.Fprintf(chains, "\tchain tunnel_source {\n\t\ttype filter hook output priority raw; policy accept;\n%s\t}\n", source.String())
	}

	// The kernel copies the mark to what carries a packet through a GRE or IPIP tunnel. That
	// one has a route of its own, maybe in another instance. After NAT, which has marks, too.
	var carried strings.Builder
	if slices.ContainsFunc(tunnels, func(o interfaces.Outer) bool { return o.Mark() != 0 }) {
		for _, t := range interfaces.Carriers(root) {
			fmt.Fprintf(&carried, "\t\toifname %q meta mark set 0\n", t.Name)
		}
	}
	if carried.Len() > 0 {
		fmt.Fprintf(chains, "\tchain tunnel_marks {\n\t\ttype filter hook postrouting priority 110; policy accept;\n%s\t}\n", carried.String())
	}

	// Sockets without an instance receive from all of them if a tunnel needs
	// it, see netif.Backend.ReceiveFromInstances. In a container this may be so
	// all the time, so the rules do not wait for such a tunnel.
	instances := vrf.All(root)[1:]
	sessions := frameMatches(root)
	if len(instances) == 0 && len(sessions) == 0 {
		return
	}
	rules := ""
	rule := func(format string, a ...any) { rules += "\t\t" + fmt.Sprintf(format, a...) + "\n" }
	// If the kernel finds no tunnel with these ends in an instance, it takes
	// one of another.
	carriers := carrierMatches(root)
	for _, match := range carriers {
		rule("%s accept", match)
	}
	if len(carriers) > 0 {
		rule("meta l4proto { gre, 4, 41 } drop")
	}
	// For these, the kernel looks at a number only, wherever a packet comes from.
	for _, match := range sessions {
		rule("%s accept", match)
	}
	if len(sessions) > 0 {
		// Without the connection table, IPv6 packets arrive here in parts. The protocol could
		// hide behind more headers in them, which nobody needs.
		rule("frag nexthdr { 0, 43, 44, 51, 60, 135 } drop")
		if len(interfaces.Sessions(root)) > 0 {
			// Only the first part has the session ID. Without it the others are of no use.
			rule("meta l4proto 115 frag frag-off != 0 accept")
			rule("meta l4proto 115 drop")
		}
		if ports := sessionPorts(root); len(ports) > 0 {
			rule("udp dport %s drop", nft.Ports(ports))
		}
	}
	for _, t := range tunnels {
		switch {
		case t.Port == "" || t.Disabled: // the port is unknown, or free for others
		case t.Instance == "":
			rule("iifname %q udp dport %s drop", vrf.Pattern, t.Port)
		default:
			rule("iifname != %q udp dport %s drop", vrf.Device(t.Instance), t.Port)
			rule("udp dport %s accept", t.Port)
		}
	}
	// An instance with BFD or a DHCP relay has a socket of its own. Without one, its packets
	// must not come to that of the default instance.
	for _, i := range instances {
		for _, r := range []struct {
			v6   bool
			port int
		}{{false, 67}, {true, 547}} {
			if len(dhcprelay.Interfaces(root, r.v6)) > 0 && !dhcprelay.Uses(root, i.Name, r.v6) {
				rule("iifname %q udp dport %d drop", vrf.Device(i.Name), r.port)
			}
		}
		if !routing.UsesBFD(i) {
			rule("iifname %q %s drop", vrf.Device(i.Name), bfdPorts)
		}
	}
	if usesInstance(root) {
		// Forged answers to what the router asks in the default instance, such
		// as DNS, may come from another one that has the same addresses.
		// Packets of an instance pass its device first.
		others := []string{strconv.Quote(vrf.Pattern)}
		for _, i := range instances {
			for _, name := range i.Node.Strs("interface") {
				others = append(others, strconv.Quote(name))
			}
		}
		fmt.Fprintf(chains, "\tchain default_connections {\n\t\ttype filter hook output priority filter - 20; policy accept;\n"+
			"\t\toifname != %s meta l4proto udp ct mark set %s\n\t}\n", nft.Set(others), inDefault)
		rule("iifname %q meta l4proto udp ct mark %s drop", vrf.Pattern, inDefault)
	}
	if rules != "" {
		fmt.Fprintf(chains, "\tchain between_instances {\n\t\ttype filter hook input priority filter - 20; policy accept;\n%s\t}\n", rules)
	}
}

// carrierMatches matches the packets that belong to GRE and IPIP tunnels. It has
// to be as exact as the kernel: without a tunnel that fits, the kernel gives a
// packet to one of another instance.
func carrierMatches(root *config.Node) (out []string) {
	for _, t := range interfaces.Carriers(root) {
		if t.Disabled {
			continue
		}
		in := fmt.Sprintf("iifname != %q", vrf.Pattern)
		if t.Instance != "" {
			in = fmt.Sprintf("iifname %q", vrf.Device(t.Instance))
		}
		protocol := "gre"
		if t.Kind == netif.IPIP {
			protocol = "{ 4, 41 }" // IPv4 and IPv6 inside
		}
		family := map[bool]string{true: "ip", false: "ip6"}[t.Remote.Is4()]
		match := fmt.Sprintf("%s %s saddr %s", in, family, t.Remote)
		if t.Local.IsValid() {
			match += fmt.Sprintf(" %s daddr %s", family, t.Local)
		}
		match += " meta l4proto " + protocol
		if t.Kind == netif.GRE {
			// The bits say whether there is a checksum and a key. The kernel
			// drops packets with a checksum, and the key is behind it.
			match += " @th,0,1 0 @th,2,1 "
			if t.Key == 0 {
				match += "0"
			} else {
				match += fmt.Sprintf("1 @th,32,32 %d", t.Key)
			}
		}
		out = append(out, match)
	}
	return out
}

// frameMatches matches the packets that belong to L2TP sessions and VXLANs.
func frameMatches(root *config.Node) (out []string) {
	for _, s := range interfaces.Segments(root) {
		if s.Disabled || len(s.Remotes) == 0 {
			continue
		}
		in := fmt.Sprintf("iifname != %q", vrf.Pattern)
		if s.Instance != "" {
			in = fmt.Sprintf("iifname %q", vrf.Device(s.Instance))
		}
		family := map[bool]string{true: "ip", false: "ip6"}[s.Local.Is4()]
		remotes := make([]string, len(s.Remotes))
		for i, r := range s.Remotes {
			remotes[i] = r.String()
		}
		out = append(out, fmt.Sprintf("%s %s saddr %s %s daddr %s udp dport %d @th,96,24 %d", in, family, nft.Set(remotes), family, s.Local, s.Port, s.VNI))
	}
	for _, s := range interfaces.Sessions(root) {
		if s.Disabled {
			continue
		}
		in := fmt.Sprintf("iifname != %q", vrf.Pattern)
		if s.Instance != "" {
			in = fmt.Sprintf("iifname %q", vrf.Device(s.Instance))
		}
		family := map[bool]string{true: "ip", false: "ip6"}[s.Remote.Is4()]
		match := fmt.Sprintf("%s %s saddr %s %s daddr %s", in, family, s.Remote, family, s.Local)
		if s.Encapsulation == netif.OverUDP {
			match += fmt.Sprintf(" udp sport %d udp dport %d @th,96,32 %d", s.RemotePort, s.LocalPort, s.SessionID)
		} else {
			match += fmt.Sprintf(" meta l4proto 115 @th,0,32 %d", s.SessionID)
		}
		out = append(out, match)
	}
	return out
}

func sessionPorts(root *config.Node) (ports []string) {
	for _, s := range interfaces.Segments(root) {
		if !s.Disabled {
			ports = append(ports, strconv.Itoa(int(s.Port)))
		}
	}
	for _, s := range interfaces.Sessions(root) {
		if s.Encapsulation == netif.OverUDP && !s.Disabled {
			ports = append(ports, strconv.Itoa(int(s.LocalPort)))
		}
	}
	return ports
}
