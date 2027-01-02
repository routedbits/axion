package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/probe"
	"github.com/routedbits/axion/internal/supervise"
)

const maxHops = 30

var (
	commonOptions = options{
		{name: "source", value: "<address>", help: "Source address"},
		{name: "size", value: "<bytes>", help: "Payload size in bytes"},
		{name: "interval", value: "<seconds>", help: "Seconds between probes"},
		{name: "family", value: "<family>", help: "Address family to use for a host name", choices: []string{"inet", "inet6"}},
		{name: "do-not-fragment", help: "Do not allow fragmentation on the path"},
		instanceOption,
	}
	pingOptions = append(options{
		{name: "count", value: "<count>", help: "Number of probes (default: until Ctrl-C, or 5 without a terminal)"},
		{name: "path-mtu", help: "Find the path MTU"},
	}, commonOptions...)
	traceOptions = append(options{
		{name: "count", value: "<count>", help: "Number of probes per hop"},
		{name: "hops", value: "<count>", help: "Maximum number of hops (default: 30)"},
	}, commonOptions...)
	mtrOptions = append(options{
		{name: "paths", value: "<count>", help: "Number of parallel flows, 2 to 32, to test load-balanced paths"},
		{name: "port", value: "<port>", help: "TCP destination port, with paths (default: 443)"},
	}, traceOptions...)
)

func probeRequest(o options, args []string, name string, count, hops int) (api.ProbeRequest, error) {
	v, target, err := o.parse(args, 1)
	if err != nil {
		return api.ProbeRequest{}, err
	}
	if len(target) != 1 {
		return api.ProbeRequest{}, fmt.Errorf("usage: %s <host> [<option> [<value>]]", name)
	}
	r := api.ProbeRequest{Target: target[0], Family: v["family"], Source: v["source"], Instance: v["instance"], DF: v["do-not-fragment"] != ""}
	if r.PathMTU = v["path-mtu"] != ""; r.PathMTU {
		for _, other := range []string{"count", "size", "interval"} {
			if v[other] != "" {
				return r, fmt.Errorf("path-mtu cannot be combined with %s", other)
			}
		}
		return r, nil
	}
	var errs [3]error
	r.Count, errs[0] = number(v, "count", count, 1, 1000000)
	r.Hops, errs[1] = number(v, "hops", hops, 1, probe.MaxHops)
	smallest := 0
	if hops > 0 {
		smallest = probe.MinTraceSize
	}
	r.Size, errs[2] = number(v, "size", 56, smallest, probe.MaxSize)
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
	if r.PathMTU {
		return s.pathMTU(ctx, r)
	}
	stats := &probe.Stats{}
	if s.json {
		return s.pingData(ctx, r)
	}
	if r.Count == 0 {
		s.endless()
	}
	err = client.Stream(ctx, s.Client, "POST", "/v1/probe", nil, r, func(e api.ProbeEvent) error {
		switch {
		case e.Target != nil:
			s.printf("Probing %s (%s) with %d bytes\n", r.Target, e.Target, r.Size)
		case e.Host != nil && (e.Host.Name != "" || e.Host.AS != ""):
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

// pingData prints everything at the end, for programs.
func (s *Shell) pingData(ctx context.Context, r api.ProbeRequest) error {
	var out struct {
		Target   netip.Addr     `json:"target"`
		Sent     int            `json:"sent"`
		Received int            `json:"received"`
		Loss     float64        `json:"loss_percent"`
		Min      float64        `json:"min_ms"`
		Avg      float64        `json:"avg_ms"`
		Max      float64        `json:"max_ms"`
		Results  []probe.Result `json:"results"`
	}
	r.Count = cmp.Or(r.Count, 5)
	stats := &probe.Stats{}
	err := client.Stream(ctx, s.Client, "POST", "/v1/probe", nil, r, func(e api.ProbeEvent) error {
		if e.Target != nil {
			out.Target = *e.Target
		}
		if e.Result != nil {
			stats.Add(*e.Result)
			out.Results = append(out.Results, *e.Result)
		}
		return nil
	})
	if err != nil {
		return err
	}
	out.Sent, out.Received, out.Loss, out.Min, out.Avg, out.Max = stats.Sent, stats.Received, stats.Loss(), stats.Best, stats.Avg, stats.Worst
	return s.show(out, nil)
}

// pathMTU searches the largest packet that reaches a host.
func (s *Shell) pathMTU(ctx context.Context, r api.ProbeRequest) error {
	var out struct {
		Target netip.Addr `json:"target"`
		*probe.PathMTU
		Results []probe.Result `json:"results"`
	}
	err := client.Stream(ctx, s.Client, "POST", "/v1/probe", nil, r, func(e api.ProbeEvent) error {
		switch {
		case e.Target != nil:
			out.Target = *e.Target
			if !s.json {
				s.printf("Searching the path MTU to %s (%s)\n", r.Target, e.Target)
			}
		case e.Host != nil && (e.Host.Name != "" || e.Host.AS != "") && !s.json:
			s.printf("%s\n", s.paint(dim, hostLine(*e.Host)))
		case e.Result != nil:
			out.Results = append(out.Results, *e.Result)
			if !s.json {
				s.sizeLine(*e.Result)
			}
		case e.PathMTU != nil:
			out.PathMTU = e.PathMTU
		}
		return nil
	})
	if err != nil || out.PathMTU == nil {
		return err // or interrupted
	}
	return s.show(out, func() { s.printPathMTU(out.Target, *out.PathMTU) })
}

// sizeLine prints what has become of packets of one size.
func (s *Shell) sizeLine(r probe.Result) {
	text := ""
	switch {
	case r.Kind == probe.Reply:
		text = s.latency(r.RTT)
	case r.Kind == probe.Timeout && r.Round == 1:
		text = s.paint(red, "no answer to 1 probe")
	case r.Kind == probe.Timeout:
		text = s.paint(red, fmt.Sprintf("no answer to %d probes", r.Round))
	case r.MTU > 0:
		text = s.paint(red, fmt.Sprintf("too big, %s reports MTU %d", r.From, r.MTU))
	default:
		text = s.paint(red, failure(r))
	}
	s.printf("%5d bytes: %s\n", r.Size, text)
}

func (s *Shell) printPathMTU(target netip.Addr, p probe.PathMTU) {
	switch {
	case !p.Reached:
		s.printf("%s has not answered.\n", target)
	case p.TooLarge > 0:
		s.printf("%d bytes got through, %d did not.\n", p.MTU, p.TooLarge)
	case p.MTU == p.InterfaceMTU:
		s.printf("%d bytes got through, the MTU of %s.\n", p.MTU, p.Interface)
	case p.Complete:
		s.printf("%d bytes got through, the largest size of a packet.\n", p.MTU)
	default:
		s.printf("%d bytes got through.\n", p.MTU)
	}
	for _, l := range p.Limits {
		if l.MTU > 0 {
			s.printf("%s has reported the MTU %d.\n", l.From, l.MTU)
		} else {
			s.printf("%s has reported a limit without its size.\n", l.From)
		}
	}
	if p.TooLarge > 0 && len(p.Limits) == 0 {
		s.printf("No router has reported a limit.\n")
	}
	if !p.Complete {
		s.printf("The search ended before it was complete.\n")
	}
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
	s.printf("seq=%d %s\n", r.Round, s.paint(red, failure(r)))
}

// failure says why there was no reply.
func failure(r probe.Result) string {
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
	return text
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
		p.target, p.path.Target = e.Target.String(), *e.Target
	case e.Host != nil:
		p.hosts[e.Host.Address] = *e.Host
	case e.Result != nil:
		p.path.Add(*e.Result)
		p.rounds = max(p.rounds, e.Result.Round)
	}
	return nil
}

// hopData is a line of a trace, for programs.
type hopData struct {
	Hop      int        `json:"hop"`
	Hosts    []api.Host `json:"hosts"` // the latest one last
	Sent     int        `json:"sent"`
	Received int        `json:"received"`
	Loss     float64    `json:"loss_percent"`
	Last     float64    `json:"last_ms"`
	Avg      float64    `json:"avg_ms"`
	Best     float64    `json:"best_ms"`
	Worst    float64    `json:"worst_ms"`
	Jitter   float64    `json:"jitter_ms"`
	MPLS     []int      `json:"mpls_labels,omitempty"`
	Detail   string     `json:"detail,omitempty"`
}

func (p *path) data() any {
	p.mu.Lock()
	defer p.mu.Unlock()
	hops := []hopData{}
	for _, h := range p.path.Hops() {
		d := hopData{h.Hop, []api.Host{}, h.Sent, h.Received, h.Loss(), h.Last, h.Avg, h.Best, h.Worst, h.Jitter, h.MPLS, h.Detail}
		for _, a := range h.From {
			x := p.hosts[a]
			x.Address = a
			d.Hosts = append(d.Hosts, x)
		}
		hops = append(hops, d)
	}
	return struct {
		Target  string    `json:"target"`
		Reached bool      `json:"reached"`
		Hops    []hopData `json:"hops"`
	}{p.target, p.path.Reached(), hops}
}

// hopFields are the columns of a path. The note says why it ends, and which labels packets have.
var hopFields = []field{
	{name: "Hop", right: true}, {name: "Address"}, {name: "Name", rank: 1, shorten: cutEnd, least: map[int]int{9: 40, 3: 20}}, {name: "AS", rank: 4}, {name: "Loss", right: true}, {name: "Sent", right: true, rank: 5},
	{name: "Last", right: true, rank: 3}, {name: "Avg", right: true}, {name: "Best", right: true, rank: 6}, {name: "Worst", right: true, rank: 6}, {name: "Jitter", right: true, rank: 7}, {name: "History", rank: 8}, {name: "Note", usual: none},
}

func (s *Shell) printPath(p *path, history bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	fields := hopFields
	if !history {
		fields = slices.DeleteFunc(slices.Clone(fields), func(f field) bool { return f.name == "History" })
	}
	s.list(fields, each(p.path.Hops(), func(h *probe.Stats) []string {
		cells := []string{strconv.Itoa(h.Hop), s.paint(dim, "no answer"), none, none, s.paint(dim, "100%"), strconv.Itoa(h.Sent), none, none, none, none, none, none}
		var notes []string
		if len(h.From) > 0 {
			latest := h.From[len(h.From)-1]
			host, color := p.hosts[latest], green
			if h.Loss() >= 20 {
				color = red
			} else if h.Loss() > 0 {
				color = yellow
			}
			cells[1], cells[2], cells[3], cells[4] = latest.String(), cmp.Or(host.Name, none), cmp.Or(host.AS, none), s.paint(color, fmt.Sprintf("%.0f%%", h.Loss()))
			if n := len(h.From) - 1; n > 0 {
				cells[1] += fmt.Sprintf(" +%d", n) // the path is shared by several
			}
			if h.Detail != "" {
				notes = append(notes, s.paint(red, h.Detail))
			}
			if len(h.MPLS) > 0 {
				notes = append(notes, fmt.Sprintf("MPLS %v", h.MPLS))
			}
		}
		if h.Received > 0 { // otherwise it is silent or refuses, and there are no times
			for i, ms := range []float64{h.Last, h.Avg, h.Best, h.Worst, h.Jitter} {
				cells[6+i] = fmt.Sprintf("%.1f", ms)
			}
			cells[11] = sparkline(h.History, 20)
		} else if len(h.From) > 0 {
			cells[4] = s.paint(red, "100%")
		}
		if !history {
			cells = cells[:11]
		}
		return append(cells, cmp.Or(strings.Join(notes, ", "), none))
	}))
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
		r.IntervalMS = 100 // the first line is complete after three of them
	}
	p := &path{hosts: map[netip.Addr]api.Host{}}
	if s.json {
		err := client.Stream(ctx, s.Client, "POST", "/v1/probe", nil, r, p.add)
		if p.rounds == 0 {
			return err
		}
		return errors.Join(err, s.show(p.data(), nil))
	}
	l := &trace{shell: s, path: p, request: r, results: map[[2]int]probe.Result{}}
	err = client.Stream(ctx, s.Client, "POST", "/v1/probe", nil, r, func(e api.ProbeEvent) error {
		_ = p.add(e)
		if e.Target != nil {
			s.printf("Path to %s (%s), at most %d hops, %d bytes\n", r.Target, e.Target, r.Hops, r.Size)
		}
		if e.Result != nil {
			l.results[[2]int{e.Result.Hop, e.Result.Round}] = *e.Result
		}
		l.print(false)
		return nil
	})
	l.print(true) // without names that did not come
	return err
}

// trace prints the results of a traceroute in the order of the path, each as
// soon as those before it are there.
type trace struct {
	shell      *Shell
	path       *path
	request    api.ProbeRequest
	results    map[[2]int]probe.Result // by hop and round
	hop, round int                     // printed last
	from       netip.Addr              // printed last on this line
	last       bool                    // the path ends at this hop
	done       bool
}

func (t *trace) print(end bool) {
	s := t.shell
	for !t.done {
		hop, round := max(t.hop, 1), t.round+1
		if round > t.request.Count {
			hop, round = hop+1, 1
		}
		r, known := t.results[[2]int{hop, round}]
		if !known {
			break
		}
		host, named := t.path.hosts[r.From]
		if r.From.IsValid() && !named && !end {
			break // it comes in a moment
		}
		if round == 1 {
			s.printf("%2d", hop)
			t.from = netip.Addr{}
		}
		t.hop, t.round = hop, round
		if r.From.IsValid() && r.From != t.from {
			name := r.From.String()
			if host.Name != "" {
				name = host.Name + " (" + name + ")"
			}
			if host.AS != "" {
				name += s.paint(dim, " AS"+host.AS)
			}
			if len(r.MPLS) > 0 {
				name += fmt.Sprintf(" [MPLS %v]", r.MPLS)
			}
			s.printf("  %s", name)
			t.from = r.From
		}
		switch {
		case r.Kind == probe.Timeout:
			s.printf("  *")
		case r.From.IsValid():
			s.printf("  %s", s.latency(r.RTT))
		}
		if r.Detail != "" {
			s.printf("  %s", s.paint(red, r.Detail))
		}
		// If nothing can be sent, that is the same for all distances.
		t.last = t.last || r.Kind != probe.Timeout && r.Kind != probe.Exceeded
		if round == t.request.Count {
			s.printf("\n")
			t.done, t.last = t.last, false
		}
	}
	if end && !t.done {
		if t.round > 0 && t.round < t.request.Count {
			s.printf("\n")
		}
		if t.path.target != "" {
			s.printf("%s has not answered.\n", t.path.target)
		}
	}
}

func mtr(s *Shell, ctx context.Context, args []string) error {
	if mtrOptions.has(args, "paths") || mtrOptions.has(args, "port") {
		return s.paths(ctx, args)
	}
	r, err := probeRequest(mtrOptions, args, "mtr", 0, maxHops)
	if err != nil {
		return err
	}
	p := &path{hosts: map[netip.Addr]api.Host{}}
	if s.screen == nil || s.json {
		if r.Count == 0 {
			r.Count = 10
		}
		err := client.Stream(ctx, s.Client, "POST", "/v1/probe", nil, r, p.add)
		if err != nil {
			return err
		}
		return s.show(p.data(), func() { s.printPath(p, false) })
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	failed := supervise.Result("cli", func() error { return client.Stream(ctx, s.Client, "POST", "/v1/probe", nil, r, p.add) })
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
	{name: "filter", value: `<"expression">`, help: `Capture filter, such as "tcp port 179"`},
	{name: "verbose", help: "Show more details of each packet"},
	{name: "pcap", help: "Output in pcap format, such as for: ssh <router> monitor traffic eth0 pcap | wireshark -k -i -"},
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
	if o["count"] == "" {
		s.endless()
	}
	err = s.Client.Do(ctx, "GET", "/v1/capture", q, nil, s.Out)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// welcome greets a user after the login.
func (s *Shell) welcome(ctx context.Context, session api.Session) {
	if session.Message == "" && !session.HideStatus {
		s.drawLogo()
	}
	s.printf("%s", session.Message)
	if session.HideStatus {
		return
	}
	d := s.dashboard(ctx, false)
	for line := range strings.Lines(strings.TrimLeft(d.brief(s), "\n")) {
		s.paragraph(strings.TrimSuffix(line, "\n"))
	}
}
