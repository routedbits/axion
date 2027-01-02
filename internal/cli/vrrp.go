package cli

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/vrf"
	"github.com/routedbits/axion/internal/vrrp"
)

// vrrpFields are the columns of the list of groups. All addresses stay: they tell what is
// at stake.
var vrrpFields = []field{
	{name: "Interface"}, {name: "Group", right: true}, instance, {name: "State"}, lasting,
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
				s.printf("None.\n")
				return
			}
			if !detail {
				s.sorted(vrrpFields, each(l, func(g vrrp.Status) []string { return s.vrrpRow(g) }))
				return
			}
			for i, g := range l {
				if i > 0 {
					s.printf("\n")
				}
				s.title(g.Interface, fmt.Sprintf(" group %d, %s", g.Group, map[string]string{"inet": "IPv4", "inet6": "IPv6"}[g.Family]))
				priority := strconv.Itoa(g.Priority)
				if g.Priority != g.Configured {
					priority += " instead of " + strconv.Itoa(g.Configured)
				}
				s.facts([][2]string{{"State", lasts(s.vrrpState(g), since(g.Since))}, {"Reason", g.Reason}, {"Changes", strconv.FormatUint(g.Changes, 10)}, {"Instance", cmp.Or(g.Instance, vrf.Default)}, {"Addresses", shared(g.Addresses)}, {"Active router", g.Router},
					{"Priority", priority}, {"Missing", strings.Join(g.Missing, ", ")}})
			}
		})
	}
}

// vrrpState also says whether the router gives way to others for maintenance.
func (s *Shell) vrrpState(g vrrp.Status) string {
	out := g.State
	switch g.State {
	case vrrp.Active:
		out = s.paint(green, out)
	case vrrp.Down:
		return s.paint(red, out)
	}
	if g.Draining {
		out += ", draining"
	}
	return out
}

func (s *Shell) vrrpRow(g vrrp.Status) []string {
	l := g.Addresses
	if g.Family == "inet6" && len(l) > 1 {
		l = l[1:] // the first one is link-local
	}
	return []string{g.Interface, strconv.Itoa(g.Group), cmp.Or(g.Instance, vrf.Default), s.vrrpState(g), since(g.Since), strconv.Itoa(g.Priority), cmp.Or(g.Router, none), shared(l)}
}

func shared(l []netip.Addr) string {
	var out []string
	for _, a := range l {
		out = append(out, a.String())
	}
	return strings.Join(out, ", ")
}
