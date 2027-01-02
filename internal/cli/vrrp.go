package cli

import (
	"cmp"
	"context"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/vrf"
	"github.com/routedbits/axion/internal/vrrp"
)

// vrrpFields are the columns of the list of groups. All addresses stay: they tell what is
// at stake.
var vrrpFields = []field{
	{name: "Interface"}, {name: "Group", right: true}, {name: "Instance", usual: vrf.Default}, {name: "State"}, lasting,
	{name: "Priority", right: true, rank: 5}, {name: "Active router", rank: 4}, {name: "Addresses"},
}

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
				rows := make([][]string, len(l))
				for i, g := range l {
					addresses := g.Addresses
					if g.Family == "inet6" && len(addresses) > 1 {
						addresses = addresses[1:] // the first one is link-local
					}
					rows[i] = []string{g.Interface, strconv.Itoa(g.Group), cmp.Or(g.Instance, vrf.Default), state(g), since(g), strconv.Itoa(g.Priority), cmp.Or(g.Router, none), join(addresses)}
				}
				s.list(vrrpFields, rows)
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
