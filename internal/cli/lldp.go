package cli

import (
	"cmp"
	"context"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/lldp"
)

// portRoom is how much of the name of a port fits on a line, or 0 without a limit. Names come
// from strangers and may be longer than any terminal.
func (s *Shell) portRoom(l []lldp.Neighbor) int {
	columns := s.columns()
	if columns == 0 {
		return 0
	}
	first, system := width("Interface"), width("System")
	for _, n := range l {
		first, system = max(first, width(n.Interface)), max(system, width(cmp.Or(n.System, n.Chassis)))
	}
	return max(minCut, columns-first-min(minCut, system)-width("Valid for")-3*gap)
}

func showLLDP(detail bool) func(*Shell, context.Context) error {
	return func(s *Shell, ctx context.Context) error {
		l, err := client.Get[[]lldp.Neighbor](ctx, s.Client, "/v1/lldp/neighbors", nil)
		if err != nil {
			return err
		}
		return s.show(l, func() {
			if len(l) == 0 {
				s.printf("No neighbors.\n")
				return
			}
			valid := func(n lldp.Neighbor) time.Duration { return max(0, time.Until(n.Expires)).Round(time.Second) }
			if !detail {
				room := s.portRoom(l)
				s.table(func(row func(...any)) {
					row("Interface", "Port", freeText(0, "System"), freeText(1, "Description"), "Valid for")
					for _, n := range l {
						port := n.Port
						if room > 0 && width(port) > room {
							port = clip(port, room-1) + "…"
						}
						row(n.Interface, port, cmp.Or(n.System, n.Chassis), cmp.Or(n.PortDescription, "-"), valid(n))
					}
				})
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
					{"Description", n.Description}, {"Addresses", strings.Join(addresses, ", ")}, {"Seen since", n.Since.UTC().Format(time.DateTime)}, {"Valid for", valid(n).String()}} {
					if x[1] != "" {
						s.paragraph("  " + x[0] + ": " + x[1])
					}
				}
			}
		})
	}
}
