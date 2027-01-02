package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/firewall"
)

// scope selects filters: all, those used at a place, or one by name.
type scope struct{ place, name string }

// scoped are the commands that show a part of the firewall.
func scoped(data bool, run func(*Shell, context.Context, scope) error) []*command {
	verb := "Show "
	if !data {
		verb = "Monitor "
	}
	at := func(place, help string) *command {
		return &command{name: place, help: verb + help, data: data, run: noArgs(func(s *Shell, ctx context.Context) error { return run(s, ctx, scope{place: place}) })}
	}
	return []*command{
		{name: firewall.ControlPlane, help: verb + "the packets dropped by control plane protection", data: data, run: noArgs(func(s *Shell, ctx context.Context) error {
			return run(s, ctx, scope{name: firewall.ControlPlane})
		})},
		{name: "filter", help: verb + "one filter", data: data, ready: atLeast(1), complete: completeFilter, run: func(s *Shell, ctx context.Context, args []string) error {
			if len(args) != 1 {
				return errors.New("the name of one filter is needed")
			}
			return run(s, ctx, scope{name: args[0]})
		}},
		at("forward", "the filter for transit packets"),
		at("input", "the filter for packets to this router"),
		at("output", "the filter for packets from this router"),
		{name: firewall.SourceCheck, help: verb + "the packets dropped by source address validation", data: data, run: noArgs(func(s *Shell, ctx context.Context) error {
			return run(s, ctx, scope{name: firewall.SourceCheck})
		})},
	}
}

func completeFilter(s *Shell, ctx context.Context, args []string) (out []config.Candidate) {
	if len(args) > 0 {
		return nil
	}
	l, _ := s.filters(ctx, scope{}) // only a convenience
	for _, f := range l {
		if f.Name != firewall.ControlPlane && f.Name != firewall.SourceCheck {
			out = append(out, config.Candidate{Word: f.Name, Help: place(f)})
		}
	}
	return out
}

func (s *Shell) filters(ctx context.Context, x scope) ([]firewall.Filter, error) {
	l, err := client.Get[[]firewall.Filter](ctx, s.Client, "/v1/firewall/filters", nil)
	if err != nil {
		return nil, err
	}
	l = slices.DeleteFunc(l, func(f firewall.Filter) bool {
		return x.name != "" && f.Name != x.name || x.place != "" && !slices.Contains(f.Places, x.place)
	})
	switch {
	case len(l) > 0 || x.name == "":
		return l, nil
	case x.name == firewall.ControlPlane:
		return nil, errors.New("the control plane protection is disabled")
	case x.name == firewall.SourceCheck:
		return nil, errors.New("no interface checks source addresses")
	}
	return nil, fmt.Errorf("there is no filter %s", x.name)
}

func place(f firewall.Filter) string {
	switch {
	case f.Name == firewall.ControlPlane, f.Name == firewall.SpeedTest:
		return "before input"
	case f.Name == firewall.SourceCheck:
		return "before all others"
	case len(f.Places) == 0:
		return "not in use"
	}
	return strings.Join(f.Places, ", ")
}

// termFields are the columns of the terms of filters, in the order in which packets meet them.
// Excess is what a term has dropped because its maximum-rate was reached.
var termFields = []field{
	{name: "Filter"}, {name: "Term"}, {name: "Action"}, {name: "Packets", right: true, rank: 3}, {name: "Bytes", right: true, rank: 5},
	{name: "Excess packets", right: true, rank: 4, usual: none}, {name: "Excess bytes", right: true, rank: 5, usual: none}, {name: "Place", rank: 6},
}

func showFirewall(s *Shell, ctx context.Context, x scope) error {
	l, err := s.filters(ctx, x)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.tracked(ctx)
		var rows [][]string
		for _, f := range l {
			rows = append(rows, each(f.Terms, func(t firewall.Term) []string {
				packets, bytes := none, none
				if t.MaximumRate > 0 {
					packets, bytes = count(t.ExcessPackets), amount(t.ExcessBytes)
				}
				return []string{f.Name, t.Name, act(f, t), count(t.Packets), amount(t.Bytes), packets, bytes, place(f)}
			})...)
		}
		s.list(termFields, rows)
	})
}

// act says what a term does with packets.
func act(f firewall.Filter, t firewall.Term) string {
	out := t.Action
	if t.Limit > 0 {
		word := "up to"
		if f.Name == firewall.ControlPlane {
			word = "over"
		}
		out += fmt.Sprintf(" %s %s/s", word, count(uint64(t.Limit)))
	}
	if t.PerSource {
		out += " per source"
	}
	if t.MaximumRate > 0 {
		out += " up to " + si(float64(t.MaximumRate), "bps")
	}
	if t.Log {
		out += ", log"
	}
	return out
}

// amount is a number of bytes for people.
func amount(n uint64) string {
	if n < 1<<10 {
		return fmt.Sprintf("%d B", n)
	}
	v, i := float64(n)/(1<<10), 0
	for ; v >= 1024 && i < 4; i++ {
		v /= 1024
	}
	return fmt.Sprintf("%.1f %ciB", v, "KMGTP"[i])
}

func monitorFirewall(s *Shell, ctx context.Context, x scope) error {
	if _, err := s.filters(ctx, x); err != nil {
		return err // a wrong name does not become right
	}
	m := newMeter()
	return s.live(ctx, refresh, func(ctx context.Context) error {
		l, err := s.filters(ctx, x)
		if err != nil {
			return err
		}
		now := time.Now()
		s.printf("%s on %s\n\n", s.paint(bold, "Firewall"), s.Host)
		var rows [][]string
		for _, f := range l {
			rows = append(rows, each(f.Terms, func(t firewall.Term) []string {
				key := f.Name + "/" + t.Name
				rate, bits := m.rate(key, t.Packets, now), 8*m.rate(key+" bytes", t.Bytes, now)
				excess, over := none, none
				if t.MaximumRate > 0 {
					excess, over = fmt.Sprintf("%5.0f", m.rate(key+" excess", t.ExcessPackets, now)), steady(8*m.rate(key+" excess bytes", t.ExcessBytes, now), "bps")
				}
				return []string{f.Name, t.Name, fmt.Sprintf("%5.0f", rate), steady(bits, "bps"), count(t.Packets), excess, over, s.paint(blue, sparkline(m.history[key], 20))}
			})...)
		}
		s.list([]field{{name: "Filter"}, {name: "Term"}, {name: "Packets/s", right: true}, {name: "Rate", right: true, rank: 5}, {name: "Packets", right: true, rank: 4},
			{name: "Excess/s", right: true, usual: none}, {name: "Excess rate", right: true, rank: 5, usual: none}, {name: "Activity", rank: 6}}, rows)
		return nil
	}, nil)
}
