package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jvoss/axion/internal/api"
	"github.com/jvoss/axion/internal/client"
	"github.com/jvoss/axion/internal/probe"
)

const maxHops = 30

var (
	commonOptions = options{
		{name: "source", value: "<address>", help: "Address of this router to use"},
		{name: "size", value: "<bytes>", help: "Size of the payload"},
		{name: "interval", value: "<seconds>", help: "Time between probes"},
		{name: "family", value: "<family>", help: "Address family for names", choices: []string{"inet", "inet6"}},
		{name: "do-not-fragment", help: "Find out what fits through the path"},
		instanceOption,
	}
	pingOptions  = append(options{{name: "count", value: "<count>", help: "Number of probes (default: until Ctrl-C, without terminal 5)"}}, commonOptions...)
	traceOptions = append(options{
		{name: "count", value: "<count>", help: "Probes per hop"},
		{name: "hops", value: "<count>", help: "Largest distance (default: 30)"},
	}, commonOptions...)
)

func probeRequest(o options, args []string, name string, count, hops int) (api.ProbeRequest, error) {
	v, target, err := o.parse(args, 1)
	if err != nil {
		return api.ProbeRequest{}, err
	}
	if len(target) != 1 {
		return api.ProbeRequest{}, fmt.Errorf("usage: %s <host> [option value]...", name)
	}
	r := api.ProbeRequest{Target: target[0], Family: v["family"], Source: v["source"], Instance: v["instance"], DF: v["do-not-fragment"] != ""}
	var errs [3]error
	r.Count, errs[0] = number(v, "count", count, 1, 1000000)
	r.Hops, errs[1] = number(v, "hops", hops, 1, probe.MaxHops)
	r.Size, errs[2] = number(v, "size", 56, 0, probe.MaxSize)
	if s := v["interval"]; s != "" {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || f < 0.1 || f > 60 {
			return r, errors.New("interval must be from 0.1 to 60 seconds")
		}
		r.IntervalMS = int(f * 1000)
	}
	return r, errors.Join(errs[:]...)
}

func ping(s *Shell, ctx context.Context, args []string) error {
	def := 5
	if s.screen != nil && !s.plain {
		def = 0 // Ctrl-C ends it
	}
	r, err := probeRequest(pingOptions, args, "ping", def, 0)
	if err != nil {
		return err
	}
	stats := &probe.Stats{}
	err = client.Stream(ctx, s.Client, "POST", "/v1/probe", nil, r, func(e api.ProbeEvent) error {
		switch {
		case e.Target != nil:
			s.printf("Probing %s (%s) with %d bytes\n", r.Target, e.Target, r.Size)
		case e.Host != nil:
			s.printf("%s\n", s.paint(dim, hostLine(*e.Host)))
		case e.Result != nil:
			stats.Add(*e.Result)
			s.pingLine(*e.Result)
		}
		return nil
	})
	if stats.Sent > 0 {
		s.printf("%d sent, %d received, %.1f%% loss", stats.Sent, stats.Received, stats.Loss())
		if stats.Received > 0 {
			s.printf("; min/avg/max/stddev %.2f/%.2f/%.2f/%.2f ms, jitter %.2f ms", stats.Best, stats.Avg, stats.Worst, stats.StdDev(), stats.Jitter)
		}
		s.printf("\n")
	}
	return err
}

func hostLine(h api.Host) string {
	out := h.Address.String() + " is " + cmp.Or(h.Name, "without name")
	if h.AS != "" {
		out += ", in AS " + h.AS
	}
	return out
}

func (s *Shell) pingLine(r probe.Result) {
	if r.Kind == probe.Reply {
		s.printf("%d bytes from %s: seq=%d ttl=%d time=%s\n", r.Bytes, r.From, r.Round, r.TTL, s.latency(r.RTT))
		return
	}
	text := r.Kind
	if r.From.IsValid() {
		text += " from " + r.From.String()
	}
	if r.Detail != "" {
		text += ": " + r.Detail
	}
	if r.MTU > 0 {
		text += fmt.Sprintf(", MTU %d", r.MTU)
	}
	s.printf("seq=%d %s\n", r.Round, s.paint(red, text))
}

func (s *Shell) latency(ms float64) string {
	color := green
	switch {
	case ms >= 200:
		color = red
	case ms >= 80:
		color = yellow
	}
	return s.paint(color, fmt.Sprintf("%.2f ms", ms))
}

// path collects the results of a trace while it is displayed.
type path struct {
	mu     sync.Mutex
	path   probe.Path
	hosts  map[netip.Addr]api.Host
	target string
	rounds int
}

func (p *path) add(e api.ProbeEvent) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case e.Target != nil:
		p.target = e.Target.String()
	case e.Host != nil:
		p.hosts[e.Host.Address] = *e.Host
	case e.Result != nil:
		p.path.Add(*e.Result)
		p.rounds = max(p.rounds, e.Result.Round)
	}
	return nil
}

func (s *Shell) printPath(p *path, history bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s.table(func(row func(...any)) {
		head := []any{"Hop", "Host", "AS", "Loss", "Sent", "Last", "Avg", "Best", "Worst", "Jitter"}
		if history {
			head = append(head, "History")
		}
		row(head...)
		for _, h := range p.path.Hops() {
			if h.Received == 0 {
				row(h.Hop, s.paint(dim, "no answer"), "", s.paint(dim, "100%"), h.Sent)
				continue
			}
			latest := h.From[len(h.From)-1]
			host := p.hosts[latest]
			name := latest.String()
			if host.Name != "" {
				name = host.Name + " (" + name + ")"
			}
			if n := len(h.From) - 1; n > 0 {
				name += fmt.Sprintf(" +%d", n) // the path is shared by several
			}
			if len(h.MPLS) > 0 {
				name += fmt.Sprintf(" [MPLS %v]", h.MPLS)
			}
			if h.Detail != "" {
				name += " " + s.paint(red, h.Detail)
			}
			color := green
			if h.Loss() >= 20 {
				color = red
			} else if h.Loss() > 0 {
				color = yellow
			}
			ms := func(v float64) string { return fmt.Sprintf("%.1f", v) }
			cells := []any{h.Hop, name, host.AS, s.paint(color, fmt.Sprintf("%.0f%%", h.Loss())), h.Sent, ms(h.Last), ms(h.Avg), ms(h.Best), ms(h.Worst), ms(h.Jitter)}
			if history {
				cells = append(cells, sparkline(h.History, 20))
			}
			row(cells...)
		}
	})
	if !p.path.Reached() && p.rounds > 0 {
		s.printf("%s has not answered.\n", p.target)
	}
}

func traceroute(s *Shell, ctx context.Context, args []string) error {
	r, err := probeRequest(traceOptions, args, "traceroute", 3, maxHops)
	if err != nil {
		return err
	}
	if r.IntervalMS == 0 {
		r.IntervalMS = 500
	}
	p := &path{hosts: map[netip.Addr]api.Host{}}
	err = client.Stream(ctx, s.Client, "POST", "/v1/probe", nil, r, p.add)
	if p.rounds > 0 {
		s.printPath(p, false)
	}
	return err
}

func mtr(s *Shell, ctx context.Context, args []string) error {
	r, err := probeRequest(traceOptions, args, "mtr", 0, maxHops)
	if err != nil {
		return err
	}
	p := &path{hosts: map[netip.Addr]api.Host{}}
	if s.screen == nil {
		if r.Count == 0 {
			r.Count = 10
		}
		err := client.Stream(ctx, s.Client, "POST", "/v1/probe", nil, r, p.add)
		s.printPath(p, false)
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	failed := make(chan error, 1)
	go func() { failed <- client.Stream(ctx, s.Client, "POST", "/v1/probe", nil, r, p.add) }()
	var problem error
	err = s.live(ctx, 500*time.Millisecond, func(context.Context) error {
		select {
		case problem = <-failed:
		default:
		}
		s.printf("%s from %s to %s\n\n", s.paint(bold, "Path"), s.Host, r.Target)
		s.printPath(p, true)
		return problem
	}, nil)
	s.printPath(p, false) // stays on the screen
	return errors.Join(err, problem)
}

var trafficOptions = options{
	{name: "count", value: "<count>", help: "Stop after this many packets"},
	{name: "filter", value: `<"expression">`, help: `Which packets, such as "tcp port 179"`},
	{name: "verbose", help: "More details"},
	{name: "pcap", help: "For other programs: ssh <router> monitor traffic eth0 pcap | wireshark -k -i -"},
}

func monitorTraffic(s *Shell, ctx context.Context, args []string) error {
	o, name, err := trafficOptions.parse(args, 1)
	if err != nil {
		return err
	}
	if len(name) != 1 {
		return errors.New("usage: monitor traffic <interface> [count <count>] [filter <expression>] [verbose] [pcap]")
	}
	q := url.Values{"interface": name, "filter": {o["filter"]}, "verbose": {o["verbose"]}}
	if o["count"] != "" {
		q.Set("count", o["count"])
	}
	if o["pcap"] != "" {
		if s.screen != nil {
			return errors.New("pcap is for programs, not for a terminal: ssh <router> monitor traffic <interface> pcap > file")
		}
		q.Set("format", "pcap")
	}
	err = s.Client.Do(ctx, "GET", "/v1/capture", q, nil, s.Out)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// welcome greets a user after the login.
func (s *Shell) welcome(ctx context.Context, session api.Session) {
	s.printf("%s", session.Message)
	if session.HideStatus {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second) // nobody likes to wait for a greeting
	defer cancel()
	d := s.dashboard(ctx)
	s.printf("%s", strings.TrimLeft(d.brief(s), "\n"))
}
