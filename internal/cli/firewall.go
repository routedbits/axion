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
	at := func(place, help string) *command {
		return &command{name: place, help: help, data: data, run: noArgs(func(s *Shell, ctx context.Context) error { return run(s, ctx, scope{place: place}) })}
	}
	return []*command{
		{name: firewall.ControlPlane, help: "Protection of the router against floods, before any filter", data: data, run: noArgs(func(s *Shell, ctx context.Context) error {
			return run(s, ctx, scope{name: firewall.ControlPlane})
		})},
		{name: "filter", help: "One filter", data: data, ready: atLeast(1), complete: completeFilter, run: func(s *Shell, ctx context.Context, args []string) error {
			if len(args) != 1 {
				return errors.New("the name of one filter is needed")
			}
			return run(s, ctx, scope{name: args[0]})
		}},
		at("forward", "Filter for packets passing through this router"),
		at("input", "Filter for packets addressed to this router"),
		at("output", "Filter for packets sent by this router"),
		{name: firewall.SourceCheck, help: "What the check of source addresses has dropped, for each interface and family", data: data, run: noArgs(func(s *Shell, ctx context.Context) error {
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

func (s *Shell) nothingAt(x scope) {
	if x.place != "" {
		s.printf("There is no filter for %s, all packets are accepted.\n", x.place)
	} else {
		s.printf("There are no filters.\n")
	}
}

func showFirewall(s *Shell, ctx context.Context, x scope) error {
	l, err := s.filters(ctx, x)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		if len(l) == 0 {
			s.nothingAt(x)
		}
		for _, f := range l {
			s.paragraph(fmt.Sprintf("%s (%s)", s.paint(bold, f.Name), place(f)))
			s.table(func(row func(...any)) {
				row("  Term", "Action", "Packets", "Bytes")
				for _, t := range f.Terms {
					row("  "+t.Name, act(f, t), amounts(count(t.Packets)), amounts(amount(t.Bytes)))
					if t.MaximumRate > 0 {
						row("    over "+si(float64(t.MaximumRate), "bps"), "discard", amounts(count(t.ExcessPackets)), amounts(amount(t.ExcessBytes)))
					}
				}
			})
			s.printf("\n")
		}
		s.tracked(ctx)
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
		out += fmt.Sprintf(" %s %d/s", word, t.Limit)
	}
	if t.PerSource {
		out += " per source"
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
		if len(l) == 0 {
			s.nothingAt(x)
			return nil
		}
		s.table(func(row func(...any)) {
			row("Filter", "Term", "Packets/s", optional(2, "Rate"), optional(1, "Packets"), optional(3, "Activity"))
			for _, f := range l {
				for _, t := range f.Terms {
					key := f.Name + "/" + t.Name
					rate, bits := m.rate(key, t.Packets, now), 8*m.rate(key+" bytes", t.Bytes, now)
					row(f.Name, t.Name, fmt.Sprintf("%.0f", rate), si(bits, "bps"), count(t.Packets), s.paint(blue, sparkline(m.history[key], 20)))
					if t.MaximumRate > 0 {
						key += " excess"
						rate, bits := m.rate(key, t.ExcessPackets, now), 8*m.rate(key+" bytes", t.ExcessBytes, now)
						row("", "  over "+si(float64(t.MaximumRate), "bps"), fmt.Sprintf("%.0f", rate), si(bits, "bps"), count(t.ExcessPackets), s.paint(red, sparkline(m.history[key], 20)))
					}
				}
			}
		})
		return nil
	}, nil)
}
