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
	return &schema.Node{Name: SourceCheck, Help: "Source address validation against the routing table (uRPF)", Children: []*schema.Node{
		{Name: "interface", Help: "Incoming interface, not including its units", Kind: schema.List, Type: interfaces.NameType, Children: []*schema.Node{
			{Name: "family", Help: "Address family", Children: []*schema.Node{
				mode("inet", "IPv4 mode; strict: best route uses this interface, loose: any route exists"),
				mode("inet6", "IPv6 mode; strict: best route uses this interface, loose: any route exists"),
			}},
		}},
	}}
}

func validateSourceCheck(root *config.Node) (errs []error) {
	for _, i := range root.Get("firewall", SourceCheck).Entries("interface") {
		// A typing error would leave the interface open.
		if interfaces.Find(root, i.Key) == nil {
			errs = append(errs, fmt.Errorf("firewall source-check interface %s: there is no such interface", i.Key))
		}
		if count(i.Get("family"), "inet", "inet6") == 0 {
			errs = append(errs, fmt.Errorf("firewall source-check interface %s: family inet or family inet6 is needed", i.Key))
		}
	}
	return errs
}

// renderSourceCheck writes the counters and the chains. They come before everything else,
// while the kernel still knows the real interface of packets in an instance. Each
// interface has a chain of its own: with a list, packets of all others would have to walk
// through it, and there may be hundreds of customers.
func renderSourceCheck(counters, chains *strings.Builder, root *config.Node) (terms []Term) {
	var jumps []string
	for _, i := range root.Get("firewall", SourceCheck).Entries("interface") {
		jumps = append(jumps, fmt.Sprintf("%q : jump source_%s", i.Key, i.Key))
		fmt.Fprintf(chains, "\tchain source_%s {\n", i.Key)
		for _, family := range []string{"inet", "inet6"} {
			mode := i.Get("family").Str(family)
			if mode == "" {
				continue
			}
			t := Term{Name: i.Key + "/" + family, Action: "discard"}
			terms = append(terms, t)
			// Without the interface, the whole table of its instance counts. What is
			// rejected there does not reach the main table: see lastResort in netif.
			lookup := map[string]string{strict: "fib saddr . iif oif missing", loose: "fib saddr oif missing"}[mode]
			fmt.Fprintf(counters, "\tcounter %s { }\n", counterName(SourceCheck, t.Name))
			fmt.Fprintf(chains, "\t\t%s %s counter name %s drop\n", familyMatch(family == "inet"), lookup, counterName(SourceCheck, t.Name))
		}
		chains.WriteString("\t}\n")
	}
	if len(jumps) > 0 {
		chains.WriteString("\tchain source_check {\n\t\ttype filter hook prerouting priority raw - 10; policy accept;\n")
		// Who has no address yet asks for one, and neighbors talk to each other. The kernel
		// does not forward such packets to other links.
		chains.WriteString("\t\tip saddr 0.0.0.0 udp sport 68 udp dport 67 accept\n\t\tip6 saddr { ::, fe80::/10 } accept\n")
		fmt.Fprintf(chains, "\t\tiifname vmap { %s }\n\t}\n", strings.Join(jumps, ", "))
	}
	return terms
}
