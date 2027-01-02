package cli

import (
	"cmp"
	"context"
	"strings"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/lldp"
)

// lldpFields are the columns of the list of neighbors. Their names come from strangers and may
// be longer than any terminal.
var lldpFields = []field{
	{name: "Interface"}, {name: "System", shorten: cutEnd, least: map[int]int{3: 20, 1: minText}}, {name: "Port", shorten: cutEnd, least: map[int]int{1: minText}},
	{name: "Description", rank: 2, shorten: cutEnd, least: map[int]int{9: 40, 3: 20}}, {name: "Valid for", right: true, rank: 3},
}

func showLLDP(detail bool) func(*Shell, context.Context) error {
	return func(s *Shell, ctx context.Context) error {
		l, err := client.Get[[]lldp.Neighbor](ctx, s.Client, "/v1/lldp/neighbors", nil)
		if err != nil {
			return err
		}
		return s.show(l, func() {
			if len(l) == 0 {
				s.printf("None.\n")
				return
			}
			valid := func(n lldp.Neighbor) string { return left(n.Expires) }
			if !detail {
				s.sorted(lldpFields, each(l, func(n lldp.Neighbor) []string {
					return []string{n.Interface, cmp.Or(n.System, n.Chassis), cmp.Or(n.Port, none), cmp.Or(n.PortDescription, none), valid(n)}
				}))
				return
			}
			for i, n := range l {
				if i > 0 {
					s.printf("\n")
				}
				s.printf("%s\n", n.Interface)
				var addresses []string
				for _, a := range n.Addresses {
					addresses = append(addresses, a.String())
				}
				for _, x := range [][2]string{{"System", n.System}, {"Chassis", n.Chassis}, {"Port", n.Port}, {"Port description", n.PortDescription},
					{"Description", n.Description}, {"Addresses", strings.Join(addresses, ", ")}, {"Seen since", utc(n.Since)}, {"Valid for", valid(n)}} {
					if x[1] != "" {
						s.paragraph("  " + x[0] + ": " + x[1])
					}
				}
			}
		})
	}
}
