package cli

import (
	"cmp"
	"context"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/vrrp"
)

func showVRRP(detail bool) func(*Shell, context.Context) error {
	return func(s *Shell, ctx context.Context) error {
		l, err := client.Get[[]vrrp.Status](ctx, s.Client, "/v1/vrrp", nil)
		if err != nil {
			return err
		}
		return s.show(l, func() {
			if len(l) == 0 {
				s.printf("No groups.\n")
				return
			}
			state := func(g vrrp.Status) string {
				switch g.State {
				case vrrp.Active:
					return s.paint(green, g.State)
				case vrrp.Down:
					return s.paint(red, g.State)
				}
				return g.State
			}
			join := func(l []netip.Addr) string {
				var out []string
				for _, a := range l {
					out = append(out, a.String())
				}
				return strings.Join(out, ", ")
			}
			since := func(g vrrp.Status) string { return age(g.Since.UTC().Format(time.RFC3339)) }
			if !detail {
				s.table(func(row func(...any)) {
					row("Interface", "Group", "Address", "State", "For", optional(1, "Priority"), optional(0, "Active router"))
					for _, g := range l {
						address := g.Addresses[len(g.Addresses)-1].String() // with IPv6, a link-local one is the first
						if n := len(g.Addresses); n > 1 && g.Family == "inet" || n > 2 {
							address += ", ..."
						}
						row(g.Interface, g.Group, address, state(g), since(g), g.Priority, cmp.Or(g.Router, "-"))
					}
				})
				return
			}
			for i, g := range l {
				if i > 0 {
					s.printf("\n")
				}
				s.printf("%s group %d, %s\n", g.Interface, g.Group, map[string]string{"inet": "IPv4", "inet6": "IPv6"}[g.Family])
				priority := strconv.Itoa(g.Priority)
				if g.Priority != g.Configured {
					priority += " instead of " + strconv.Itoa(g.Configured)
				}
				for _, x := range [][2]string{{"State", state(g) + " for " + since(g)}, {"Reason", g.Reason}, {"Changes", strconv.FormatUint(g.Changes, 10)}, {"Addresses", join(g.Addresses)}, {"Active router", g.Router},
					{"Priority", priority}, {"Missing", strings.Join(g.Missing, ", ")}, {"Instance", g.Instance}} {
					if x[1] != "" {
						s.paragraph("  " + x[0] + ": " + x[1])
					}
				}
			}
		})
	}
}
