package firewall

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/nft"
)

// renderBridges limits what the members of bridges do to each other. These packets do not
// come to the other rules, so they have a table of their own. It is empty without bridges.
func renderBridges(root *config.Node) string {
	var sets, limits, hosts, closed strings.Builder
	for _, b := range interfaces.Bridges(root) {
		if b.Closed {
			// Packets with another tag than 0 only come to the units of the bridge.
			fmt.Fprintf(&closed, "\t\tmeta ibrname %[1]q ether type != { 8021q, 8021ad } drop\n\t\tmeta ibrname %[1]q ether type 8021q vlan id 0 drop\n\t\tmeta ibrname %[1]q ether type 8021ad vlan id 0 drop\n", b.Name)
		}
		for _, m := range b.Members {
			// Packets that go in circles are mostly such ones.
			fmt.Fprintf(&limits, "\t\tiifname %q meta pkttype { broadcast, multicast } limit rate over %d/second burst %d packets drop\n", m.Name, b.FloodRate, b.FloodRate)
			if m.MaxMACs > 0 {
				set := "hosts_" + strings.ReplaceAll(m.Name, ".", "_")
				fmt.Fprintf(&sets, "\tset %s {\n\t\ttype ether_addr; size %d; flags dynamic,timeout; timeout 5m;\n\t}\n", set, m.MaxMACs)
				fmt.Fprintf(&hosts, "\t\tiifname %q update @%s { ether saddr } accept\n\t\tiifname %q drop\n", m.Name, set, m.Name)
			}
		}
	}
	if limits.Len() == 0 {
		return ""
	}
	out := sets.String() + "\tchain members {\n\t\ttype filter hook prerouting priority filter; policy accept;\n" + limits.String() + hosts.String() + "\t}\n"
	if closed.Len() > 0 {
		// Keeps the router itself out of networks where it has no address. Otherwise,
		// whoever knows the MAC address of the bridge could use it as a router.
		out += "\tchain closed {\n\t\ttype filter hook input priority filter; policy accept;\n" + closed.String() + "\t}\n"
	}
	return out
}

// applyBridges loads these rules, or removes them.
func (f *Feature) applyBridges(ctx context.Context, root *config.Node) error {
	if text := renderBridges(root); text != "" {
		return f.bridges.Load(ctx, text)
	}
	used := f.bridges.Loaded()
	if err := f.bridges.Remove(ctx); err != nil && used {
		return err
	}
	return nil // a kernel that does not know such tables has none
}

// renderMembers drops what comes to the router from a member instead of its bridge. The
// kernel does that with packets to some multicast MAC addresses, whatever is in them. No
// rule for the bridge would match them.
func renderMembers(chains *strings.Builder, root *config.Node) {
	var names []string
	for _, b := range interfaces.Bridges(root) {
		for _, m := range b.Members {
			names = append(names, strconv.Quote(m.Name))
		}
	}
	if len(names) > 0 {
		fmt.Fprintf(chains, "\tchain bridge_members {\n\t\ttype filter hook prerouting priority raw - 10; policy accept;\n\t\tiifname %s drop\n\t}\n", nft.Set(names))
	}
}

// explainBridges names what hosts of containers may lack. nft only says that there is no
// such file.
func explainBridges(err error) error {
	if s := err.Error(); strings.Contains(s, "No such file") || strings.Contains(s, "not supported") {
		return fmt.Errorf("the kernel has no support for rules in bridges, module nft_meta_bridge: %w", err)
	}
	return err
}
