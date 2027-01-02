package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/probe"
	"github.com/routedbits/axion/internal/supervise"
)

// flows collects the results of several paths while they are displayed.
type flows struct {
	mu      sync.Mutex
	flows   probe.Flows
	hosts   map[netip.Addr]api.Host
	target  string
	request api.ProbeRequest
}

func (p *flows) add(e api.ProbeEvent) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case e.Target != nil:
		p.target = e.Target.String()
	case e.Host != nil:
		p.hosts[e.Host.Address] = *e.Host
	case e.Result != nil:
		p.flows.Add(*e.Result)
	}
	return nil
}

func pathsRequest(args []string) (api.ProbeRequest, error) {
	v, _, err := mtrOptions.parse(args, 1)
	if err != nil {
		return api.ProbeRequest{}, err
	}
	if v["paths"] == "" {
		return api.ProbeRequest{}, errors.New("port needs paths")
	}
	for _, other := range []string{"size", "do-not-fragment"} {
		if v[other] != "" {
			return api.ProbeRequest{}, fmt.Errorf("paths cannot be combined with %s", other)
		}
	}
	r, err := probeRequest(mtrOptions, args, "mtr", 0, maxHops)
	if err != nil {
		return r, err
	}
	r.Size = 0
	var errs [3]error
	r.Count, errs[0] = number(v, "count", 0, 1, probe.MaxPathCount)
	r.Paths, errs[1] = number(v, "paths", 0, probe.MinPaths, probe.MaxPaths)
	r.Port, errs[2] = number(v, "port", probe.DefaultPort, 1, 65535)
	return r, errors.Join(errs[:]...)
}

// paths tests several paths at once.
func (s *Shell) paths(ctx context.Context, args []string) error {
	r, err := pathsRequest(args)
	if err != nil {
		return err
	}
	p := &flows{hosts: map[netip.Addr]api.Host{}, request: r}
	run := func(ctx context.Context) error {
		return client.Stream(ctx, s.Client, "POST", "/v1/probe", nil, r, p.add)
	}
	if s.screen == nil || s.json {
		if err := run(ctx); err != nil {
			return err
		}
		return s.show(p.data(), func() { s.printFlows(p) })
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ended := supervise.Result("cli", func() error {
		defer cancel() // unlike mtr for one path, this has an end
		return run(ctx)
	})
	err = s.live(ctx, 500*time.Millisecond, func(context.Context) error {
		s.printf("%s from %s to %s\n\n", s.paint(bold, "Paths"), s.Host, r.Target)
		s.printFlows(p)
		return nil
	}, nil)
	cancel()
	err = errors.Join(err, <-ended)
	s.printFlows(p) // stays on the screen
	return err
}

func (s *Shell) printFlows(p *flows) {
	p.mu.Lock()
	defer p.mu.Unlock()
	all, reached := p.flows.All(), p.flows.Reached()
	sent, refused := 0, false
	for _, f := range all {
		sent += f.Stats.Sent
		refused = refused || f.Refused != ""
	}
	loss := func(sent, received int) amounts {
		color := green
		if lost := sent - received; lost*5 >= sent {
			color = red
		} else if lost > 0 {
			color = yellow
		}
		return amounts(s.paint(color, fmt.Sprintf("%.1f%%", 100*float64(sent-received)/float64(sent))))
	}
	switch {
	case sent == 0:
		if p.target != "" {
			s.printf("Searching the hops to %s with TCP port %d\n", p.target, p.request.Port)
		}
	case !reached:
		s.paragraph(fmt.Sprintf("%s has not answered any of %d packets with TCP port %d.", p.target, sent, p.request.Port))
	default:
		s.printf("Flows to %s with TCP port %d\n", p.target, p.request.Port)
		s.table(func(row func(...any)) {
			head := []any{"Flow", "Source port", "Sent", "Lost", "Loss", optional(2, "Avg"), optional(1, "Best"), optional(2, "Worst"), optional(1, "Jitter")}
			if refused {
				head = append(head, "Reported")
			}
			row(head...)
			ms := func(v float64) amounts { return amounts(fmt.Sprintf("%.1f", v)) }
			for _, f := range all {
				x := f.Stats
				if x.Sent == 0 {
					continue
				}
				cells := []any{f.Number, f.SourcePort, x.Sent, x.Sent - x.Received, loss(x.Sent, x.Received)}
				if x.Received > 0 {
					cells = append(cells, ms(x.Avg), ms(x.Best), ms(x.Worst), ms(x.Jitter))
				} else {
					cells = append(cells, "", "", "", "")
				}
				if refused {
					cells = append(cells, f.Refused)
				}
				row(cells...)
			}
		})
	}
	hops := p.flows.Hops()
	if len(hops) == 0 {
		return
	}
	known := sent > 0 && reached
	if known {
		s.printf("\nHops, with the loss of their flows to %s\n", p.target)
	} else {
		s.printf("\nHops\n")
	}
	s.table(func(row func(...any)) {
		head := []any{"Hop", "Address", freeText(1, "Name"), optional(2, "AS"), "Flows"}
		if known {
			head = append(head, "Lossy", "Sent", "Lost", "Loss")
		}
		row(head...)
		for _, h := range hops {
			address, host := s.paint(dim, "no answer"), api.Host{}
			if h.Address.IsValid() {
				address, host = h.Address.String(), p.hosts[h.Address]
			}
			cells := []any{h.Hop, address, host.Name, host.AS, len(h.Flows)}
			if known && h.Sent > 0 {
				cells = append(cells, h.Lossy, h.Sent, h.Sent-h.Received, loss(h.Sent, h.Received))
			}
			row(cells...)
		}
	})
}

// flowData is one of several paths, for programs. Without any answer of the
// destination, loss is not known.
type flowData struct {
	Flow       int           `json:"flow"`
	SourcePort int           `json:"source_port"`
	Sent       int           `json:"sent"`
	Received   int           `json:"received"`
	Loss       *float64      `json:"loss_percent,omitempty"`
	Avg        float64       `json:"avg_ms"`
	Best       float64       `json:"best_ms"`
	Worst      float64       `json:"worst_ms"`
	Jitter     float64       `json:"jitter_ms"`
	Refused    string        `json:"refused,omitempty"`
	Hops       []*netip.Addr `json:"hops"` // null for one that did not answer
}

// sharedHopData is a router, and the packets of its flows to the destination.
type sharedHopData struct {
	Hop      int       `json:"hop"`
	Host     *api.Host `json:"host"` // null if it did not answer
	Flows    []int     `json:"flows"`
	Lossy    int       `json:"lossy_flows"`
	Sent     int       `json:"sent"`
	Received int       `json:"received"`
	Loss     *float64  `json:"loss_percent,omitempty"`
}

func (p *flows) data() any {
	p.mu.Lock()
	defer p.mu.Unlock()
	known := func(sent int, loss float64) *float64 {
		if sent == 0 || !p.flows.Reached() {
			return nil
		}
		return &loss
	}
	list, hops := []flowData{}, []sharedHopData{}
	for _, f := range p.flows.All() {
		x := f.Stats
		d := flowData{f.Number, f.SourcePort, x.Sent, x.Received, known(x.Sent, x.Loss()), x.Avg, x.Best, x.Worst, x.Jitter, f.Refused, []*netip.Addr{}}
		for _, a := range f.Path() {
			if a.IsValid() {
				d.Hops = append(d.Hops, &a)
			} else {
				d.Hops = append(d.Hops, nil)
			}
		}
		list = append(list, d)
	}
	for _, h := range p.flows.Hops() {
		d := sharedHopData{h.Hop, nil, h.Flows, h.Lossy, h.Sent, h.Received, known(h.Sent, h.Loss())}
		if h.Address.IsValid() {
			host := p.hosts[h.Address]
			host.Address = h.Address
			d.Host = &host
		}
		hops = append(hops, d)
	}
	return struct {
		Target  string          `json:"target"`
		Port    int             `json:"port"`
		Reached bool            `json:"reached"`
		Flows   []flowData      `json:"flows"`
		Hops    []sharedHopData `json:"hops"`
	}{p.target, p.request.Port, p.flows.Reached(), list, hops}
}
