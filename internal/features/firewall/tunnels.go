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
		for _, a := range t.Sources {
			fmt.Fprintf(&source, "\t\tmeta mark %#x %s saddr set %s\n", t.Mark(), map[bool]string{true: "ip", false: "ip6"}[a.Is4()], a)
		}
	}
	if source.Len() > 0 {
		// Before the connection table, so that answers belong to the connection.
		fmt.Fprintf(chains, "\tchain tunnel_source {\n\t\ttype filter hook output priority raw; policy accept;\n%s\t}\n", source.String())
	}

	// Sockets without an instance receive from all of them if a tunnel needs
	// it, see netif.Backend.ReceiveFromInstances. In a container this may be so
	// all the time, so the rules do not wait for such a tunnel.
	instances := vrf.All(root)[1:]
	if len(instances) == 0 {
		return
	}
	rules := ""
	rule := func(format string, a ...any) { rules += "\t\t" + fmt.Sprintf(format, a...) + "\n" }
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
