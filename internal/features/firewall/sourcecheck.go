package firewall

import (
	"fmt"
	"strings"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/schema"
)

// SourceCheck is the filter name under which the counters of the check of source
// addresses appear.
const SourceCheck = "source-check"

const (
	strict = "strict"
	loose  = "loose"
)

func sourceCheckSchema() *schema.Node {
	mode := func(family, help string) *schema.Node {
		return &schema.Node{Name: family, Help: help, Kind: schema.Leaf, Type: schema.Enum(strict, loose)}
	}
	return &schema.Node{Name: SourceCheck, Help: "Drop packets whose source address the routing table says cannot be right", Children: []*schema.Node{
		{Name: "interface", Help: "Interface on which packets arrive", Kind: schema.List, Type: interfaces.NameType, Children: []*schema.Node{
			mode("inet", "IPv4; strict: the route back leaves here, loose: there is a route"),
			mode("inet6", "IPv6; strict: the route back leaves here, loose: there is a route"),
		}},
	}}
}

func validateSourceCheck(root *config.Node) (errs []error) {
	for _, i := range root.Get("firewall", SourceCheck).Entries("interface") {
		// A typing error would leave the interface open.
		if interfaces.Find(root, i.Key) == nil {
			errs = append(errs, fmt.Errorf("firewall source-check interface %s: there is no such interface", i.Key))
		}
		if count(i, "inet", "inet6") == 0 {
			errs = append(errs, fmt.Errorf("firewall source-check interface %s: inet or inet6 is needed", i.Key))
		}
	}
	return errs
}

// renderSourceCheck writes the counters and the chain. It comes before everything else,
// while the kernel still knows the real interface of packets in an instance.
func renderSourceCheck(counters, chains *strings.Builder, root *config.Node) (terms []Term) {
	for _, i := range root.Get("firewall", SourceCheck).Entries("interface") {
		for _, family := range []string{"inet", "inet6"} {
			mode := i.Str(family)
			if mode == "" {
				continue
			}
			if len(terms) == 0 {
				chains.WriteString("\tchain source_check {\n\t\ttype filter hook prerouting priority raw - 10; policy accept;\n")
				// Who has no address yet asks for one, and neighbors talk to each other. The
				// kernel does not forward packets from these addresses.
				chains.WriteString("\t\tip saddr 0.0.0.0 udp sport 68 udp dport 67 accept\n\t\tip6 saddr { ::, fe80::/10 } accept\n")
			}
			t := Term{Name: i.Key + "/" + family, Action: "discard"}
			terms = append(terms, t)
			// Without the interface, the whole table of its instance counts. What is
			// rejected there does not reach the main table: see lastResort in netif.
			lookup := map[string]string{strict: "fib saddr . iif oif missing", loose: "fib saddr oif missing"}[mode]
			fmt.Fprintf(counters, "\tcounter %s { }\n", counterName(SourceCheck, t.Name))
			fmt.Fprintf(chains, "\t\tiifname %q %s %s counter name %s drop\n", i.Key, familyMatch(family == "inet"), lookup, counterName(SourceCheck, t.Name))
		}
	}
	if len(terms) > 0 {
		chains.WriteString("\t}\n")
	}
	return terms
}
