package cli

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"net/netip"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/vrf"
)

var (
	maintenanceOptions = options{{name: "neighbor", value: "<address|prefix>", help: "Only this BGP neighbor or listen-range, instead of the whole router",
		dynamic: completeNeighbor}, instanceOption}
	startOptions = append(options{
		{name: "minutes", value: "<number>", help: "End by itself after this time"},
		{name: "text", value: "<text>", help: "Reason for the log, and for the neighbors when their sessions are closed"},
	}, maintenanceOptions...)
)

// maintain returns a command that changes what is in maintenance.
func maintain(action string, o options) func(*Shell, context.Context, []string) error {
	return func(s *Shell, ctx context.Context, args []string) error {
		values, _, err := o.parse(args, 0)
		if err != nil {
			return err
		}
		req := api.MaintenanceRequest{Target: maintenance.Target{Instance: values["instance"], Neighbor: values["neighbor"]}, Text: values["text"]}
		if _, given := values["minutes"]; given {
			if req.Minutes, err = number(values, "minutes", 0, 1, api.MaxMaintenance); err != nil {
				return err
			}
		}
		if action == "shutdown" {
			if ok, err := s.confirmShutdown(ctx, req.Target); err != nil || !ok {
				return err
			}
		}
		return s.Client.Do(ctx, http.MethodPost, "/v1/maintenance/"+action, nil, req, nil)
	}
}

// confirmShutdown says how much is still in use. What is not in maintenance is left to the API
// to refuse.
func (s *Shell) confirmShutdown(ctx context.Context, t maintenance.Target) (bool, error) {
	l, err := client.Get[[]maintenance.Status](ctx, s.Client, "/v1/maintenance", nil)
	if err != nil {
		return false, err
	}
	for _, m := range l {
		a, err := netip.ParseAddr(t.Neighbor)
		if m.Target != t && (err != nil || m.Instance != t.Instance || !bird.SameNeighbor(m.Neighbor, a)) {
			continue
		}
		sessions, routes := 0, uint64(0)
		for _, x := range m.Sessions {
			if x.State == established {
				sessions, routes = sessions+1, routes+x.Active
			}
		}
		return sessions == 0 || s.Confirm(fmt.Sprintf("This closes %d sessions with %s active routes. Continue?", sessions, count(routes))), nil
	}
	return true, nil
}

func showMaintenance(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]maintenance.Status](ctx, s.Client, "/v1/maintenance", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		if len(l) == 0 {
			s.printf("None.\n")
		}
		for i, m := range l {
			if i > 0 {
				s.printf("\n")
			}
			s.maintenance(m)
		}
	})
}

// maintained is the heading of something in maintenance.
func maintained(w maintenance.Work) string {
	name, phase := "Router", "draining"
	if w.Neighbor != "" {
		name = "Neighbor " + w.Neighbor
	}
	if w.Instance != "" {
		name += " in " + w.Instance
	}
	if w.Shutdown {
		phase = "shut down"
	}
	return name + ", " + phase
}

// maintenanceFields are the columns of the sessions of something in maintenance.
var maintenanceFields = []field{
	{name: "  Neighbor"}, instance, {name: "State"}, {name: "Active", right: true}, {name: "Advertised", right: true, rank: 5},
	{name: "Input", right: true, rank: 4}, {name: "Output", right: true, rank: 4}, {name: "Interface", rank: 1},
}

func (s *Shell) maintenance(m maintenance.Status) {
	s.printf("%s\n", maintained(m.Work))
	s.facts([][2]string{{"Since", utc(m.Since) + ", " + since(m.Since)}, {"Until", utc(m.Until)}, {"Text", m.Text}})
	if len(m.Sessions) > 0 {
		s.sorted(maintenanceFields, each(m.Sessions, func(x maintenance.Session) []string {
			in, out := none, none
			if r := x.Rates; r != nil {
				in, out = si(r.RxBits, "bps"), si(r.TxBits, "bps")
			}
			return []string{"  " + x.Neighbor, cmp.Or(x.Instance, vrf.Default), x.State, count(x.Active), count(x.Advertised), in, out, cmp.Or(x.Interface, none)}
		}))
	}
	for _, k := range m.Kept {
		name := k.Neighbor
		if k.Instance != "" {
			name += " in " + k.Instance
		}
		s.paragraph("  " + name + " cannot send its routes again, their preference is unchanged")
	}
}
