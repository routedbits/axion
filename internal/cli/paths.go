package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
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

// flowFields are the columns of several paths. The note is what a router has reported instead of
// an answer, and its address.
var flowFields = []field{
	{name: "Flow", right: true}, {name: "Source port", right: true}, {name: "Sent", right: true}, {name: "Lost", right: true}, {name: "Loss", right: true},
	{name: "Avg", right: true, rank: 4}, {name: "Best", right: true, rank: 5}, {name: "Worst", right: true, rank: 4}, {name: "Jitter", right: true, rank: 5},
	{name: "Note", usual: none, rank: 1, shorten: cutEnd, least: map[int]int{9: 40, 3: 20}},
}

// sharedFields are the columns of the routers on these paths.
var sharedFields = []field{
	{name: "Hop", right: true}, {name: "Address"}, {name: "Name", rank: 1, shorten: cutEnd, least: map[int]int{9: 40, 3: 20}}, {name: "AS", rank: 4}, {name: "Flows", right: true},
	{name: "Lossy", right: true, usual: none}, {name: "Sent", right: true, usual: none}, {name: "Lost", right: true, usual: none}, {name: "Loss", right: true, usual: none},
}

func (s *Shell) printFlows(p *flows) {
	p.mu.Lock()
	defer p.mu.Unlock()
	reached, sent := p.flows.Reached(), 0
	var all []*probe.Flow
	for _, f := range p.flows.All() {
		if f.Stats.Sent > 0 {
			all, sent = append(all, f), sent+f.Stats.Sent
		}
	}
	// loss has the packets that were sent, those that were lost, and their share.
	loss := func(sent, received int) []string {
		color, lost := green, sent-received
		if lost*5 >= sent {
			color = red
		} else if lost > 0 {
			color = yellow
		}
		return []string{count(uint64(sent)), count(uint64(lost)), s.paint(color, fmt.Sprintf("%.1f%%", 100*float64(lost)/float64(sent)))}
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
		s.list(flowFields, each(all, func(f *probe.Flow) []string {
			x, times := f.Stats, []string{none, none, none, none}
			if x.Received > 0 {
				for i, ms := range []float64{x.Avg, x.Best, x.Worst, x.Jitter} {
					times[i] = fmt.Sprintf("%.1f", ms)
				}
			}
			return slices.Concat([]string{strconv.Itoa(f.Number), strconv.Itoa(f.SourcePort)}, loss(x.Sent, x.Received), times, []string{cmp.Or(f.Refused, none)})
		}))
	}
	hops := p.flows.Hops()
	if len(hops) == 0 {
		return
	}
	if reached {
		s.printf("\nHops, with the loss of their flows to %s\n", p.target)
	} else {
		s.printf("\nHops\n")
	}
	s.list(sharedFields, each(hops, func(h probe.SharedHop) []string {
		address, host, losses := s.paint(dim, "no answer"), api.Host{}, []string{none, none, none, none}
		if h.Address.IsValid() {
			address, host = h.Address.String(), p.hosts[h.Address]
		}
		if reached && h.Sent > 0 {
			losses = append([]string{strconv.Itoa(h.Lossy)}, loss(h.Sent, h.Received)...)
		}
		return append([]string{strconv.Itoa(h.Hop), address, cmp.Or(host.Name, none), cmp.Or(host.AS, none), strconv.Itoa(len(h.Flows))}, losses...)
	}))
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
