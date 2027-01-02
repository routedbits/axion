package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/vrf"
	"github.com/routedbits/axion/internal/vrrp"
)

var (
	maintenanceOptions = options{{name: "neighbor", value: "<address|prefix>", help: "BGP neighbor or listen-range (default: whole router)",
		dynamic: completeNeighbor},
		{name: "interface", value: "<interface>", help: "Interface, with all sessions and tunnels that use it", dynamic: completeInterfaceName}, instanceOption}
	startOptions = append(options{
		{name: "minutes", value: "<number>", help: "Minutes until maintenance mode ends automatically"},
		{name: "text", value: "<text>", help: "Reason, for the log and for the neighbors when their sessions are closed"},
	}, maintenanceOptions...)
	rebootOptions = options{
		{name: "drain", help: "Move traffic away first, and return to service when the routes are back"},
		{name: "minutes", value: "<number>", help: fmt.Sprintf("Maximum wait in minutes, for the traffic to move and again for the routes, with drain (default: %d)", api.DefaultDrain)},
		{name: "text", value: "<text>", help: "Reason for the log and the neighbors, with drain"},
	}
)

func requestReboot(s *Shell, ctx context.Context, args []string) error {
	values, _, err := rebootOptions.parse(args, 0)
	if err != nil {
		return err
	}
	if values["drain"] == "" {
		if len(values) > 0 {
			return errors.New("minutes and text need drain")
		}
		return s.confirmed(ctx, "Reboot the system?", "/v1/system/reboot")
	}
	req := api.MaintenanceRequest{Text: values["text"]}
	if req.Minutes, err = number(values, "minutes", api.DefaultDrain, 1, api.MaxDrain); err != nil {
		return err
	}
	if !s.Confirm(fmt.Sprintf("Reboot the system once its traffic is gone, or after %d minutes?", req.Minutes)) {
		return nil
	}
	return s.Client.Do(ctx, http.MethodPost, "/v1/maintenance/restart", nil, req, nil)
}

// maintain returns a command that changes what is in maintenance.
func maintain(action string, o options) func(*Shell, context.Context, []string) error {
	return func(s *Shell, ctx context.Context, args []string) error {
		values, _, err := o.parse(args, 0)
		if err != nil {
			return err
		}
		req := api.MaintenanceRequest{Target: maintenance.Target{Instance: values["instance"], Neighbor: values["neighbor"], Interface: values["interface"]}, Text: values["text"]}
		if _, given := values["minutes"]; given {
			if req.Minutes, err = number(values, "minutes", 0, 1, api.MaxMaintenance); err != nil {
				return err
			}
		}
		if action == "close-sessions" {
			if ok, err := s.confirmClosing(ctx, req.Target); err != nil || !ok {
				return err
			}
		}
		return s.Client.Do(ctx, http.MethodPost, "/v1/maintenance/"+action, nil, req, nil)
	}
}

// confirmClosing says how much is still in use. What is not in maintenance is left to the API
// to refuse.
func (s *Shell) confirmClosing(ctx context.Context, t maintenance.Target) (bool, error) {
	l, err := client.Get[[]maintenance.Status](ctx, s.Client, "/v1/maintenance", nil)
	if err != nil {
		return false, err
	}
	for _, m := range l {
		if t.Interface != "" {
			t.Instance = "" // it has only one
		}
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
	if w.Interface != "" {
		name = "Interface " + w.Interface
	}
	if w.Instance != "" {
		name += " in " + w.Instance
	}
	switch {
	case w.Ending:
		phase = "returning to service"
	case w.CloseSessions:
		phase = "sessions closed"
	case w.Restart != nil && w.Restart.Returning:
		phase = "returning to service"
	case w.Restart != nil:
		phase = "draining before a restart"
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
	facts := [][2]string{{"Since", utc(m.Since) + ", " + since(m.Since)}, {"Until", utc(m.Until)}, {"Text", m.Text}}
	if m.Interface != "" {
		in, out := "unknown", "unknown"
		if r := m.Rates; r != nil {
			in, out = si(r.RxBits, "bps"), si(r.TxBits, "bps")
		}
		facts = append(facts, [2]string{"Input", in}, [2]string{"Output", out})
	}
	s.facts(append(facts, restartFacts(m)...))
	if len(m.Sessions) > 0 {
		s.sorted(maintenanceFields, each(m.Sessions, func(x maintenance.Session) []string {
			in, out := none, none
			if r := x.Rates; r != nil {
				in, out = si(r.RxBits, "bps"), si(r.TxBits, "bps")
			}
			return []string{"  " + x.Neighbor, cmp.Or(x.Instance, vrf.Default), x.State, count(x.Active), count(x.Advertised), in, out, cmp.Or(x.Interface, none)}
		}))
	}
	if len(m.Groups) > 0 {
		fields := slices.Clone(vrrpFields)
		fields[0].name = "  " + fields[0].name
		s.sorted(fields, each(m.Groups, func(g vrrp.Status) []string {
			row := s.vrrpRow(g)
			row[0] = "  " + row[0]
			return row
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

// restartFacts are what a restart waits for.
func restartFacts(m maintenance.Status) [][2]string {
	r, p := m.Restart, m.Progress
	if r == nil || p == nil {
		return nil
	}
	if !r.Returning {
		busiest := "unknown"
		if p.Interface != "" {
			busiest = p.Interface + ", " + si(p.Traffic, "bps")
		}
		return [][2]string{{"Busiest", busiest}}
	}
	before := uint64(0)
	for _, b := range r.Before {
		before += b.Routes
	}
	restarted := map[string]string{
		maintenance.Drained:     "after the traffic was gone",
		maintenance.TimedOut:    "at the end of the time, with " + si(r.Traffic, "bps") + " of traffic",
		maintenance.Interrupted: "before the traffic was gone, for another reason",
	}[r.Outcome]
	return [][2]string{{"Restarted", restarted}, {"Sessions", fmt.Sprintf("%d, before %d", p.Sessions, len(r.Before))}, {"Routes", count(p.Routes) + ", before " + count(before)}}
}
