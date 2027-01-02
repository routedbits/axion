package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/memguard"
	"slices"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/features/firewall"
	"github.com/routedbits/axion/internal/health"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/supervise"
	"github.com/routedbits/axion/internal/vrf"
)

const (
	refresh     = 2 * time.Second
	historySize = 60
)

// meter turns counters into rates and remembers them.
type meter struct {
	last    map[string]reading
	history map[string][]float64
}

type reading struct {
	at    time.Time
	value uint64
}

func newMeter() *meter {
	return &meter{last: map[string]reading{}, history: map[string][]float64{}}
}

// rate returns the change per second since the previous call for a counter.
func (m *meter) rate(name string, value uint64, now time.Time) float64 {
	old, known := m.last[name]
	m.last[name] = reading{now, value}
	seconds := now.Sub(old.at).Seconds()
	if !known || value < old.value || seconds <= 0 {
		return 0
	}
	r := float64(value-old.value) / seconds
	h := append(m.history[name], r)
	if len(h) > historySize {
		h = slices.Clone(h[len(h)-historySize:])
	}
	m.history[name] = h
	return r
}

// utilization shows a rate as part of the speed of a link. Virtual cards often
// have no speed; then the highest rate seen is the measure.
func (s *Shell) utilization(m *meter, i api.Interface, name string, rate float64, columns int) string {
	if h := i.Hardware; h != nil && h.Speed > 0 {
		share := rate / (float64(h.Speed) * 1e6)
		return s.bar(share, columns) + fmt.Sprintf(" %4.1f%%", 100*share)
	}
	return s.paint(blue, sparkline(m.history[name], columns)) + "      "
}

func (s *Shell) interfaceRates(m *meter, l []api.Interface, columns int) {
	now := time.Now()
	s.list(loadFields, each(l, func(i api.Interface) []string {
		state := linkState(i.Link)
		in, out := 8*m.rate(i.Name+" in", i.RxBytes, now), 8*m.rate(i.Name+" out", i.TxBytes, now)
		pin, pout := m.rate(i.Name+" pin", i.RxPackets, now), m.rate(i.Name+" pout", i.TxPackets, now)
		problem := func(name string, total uint64) string {
			text := count(total)
			if m.rate(i.Name+name, total, now) > 0 {
				return s.paint(red, text)
			}
			return text
		}
		return []string{i.Name, cmp.Or(i.Instance, vrf.Default), s.paint(map[string]string{"up": green, "down": red, "disabled": dim}[state], state), cmp.Or(i.Description, none), pad(linkFor(i.Link), lastingWidth),
			steady(in, "bps"), s.utilization(m, i, i.Name+" in", in, columns), steady(pin, "pps"), steady(out, "bps"), s.utilization(m, i, i.Name+" out", out, columns), steady(pout, "pps"),
			problem(" errors", i.RxErrors+i.TxErrors), problem(" drops", i.RxDropped+i.TxDropped)}
	}))
}

// lastingWidth is for the longest time of less than 1000 days, such as 365d23h. Live lists
// always have it, so that their columns do not move when a time gets longer.
const lastingWidth = 7

// steady writes a rate with the same width each time, so that columns do not come and go.
func steady(v float64, unit string) string {
	return fmt.Sprintf("%*s", len("999.99 M"+unit), si(v, unit))
}

// loadFields are the columns of the live list of interfaces.
var loadFields = []field{
	{name: "Interface"}, instance, {name: "State"}, description, {name: "For", rank: 5},
	{name: "Input", right: true}, {name: "Load in", rank: 6}, {name: "Packets in", right: true, rank: 7},
	{name: "Output", right: true}, {name: "Load out", rank: 6}, {name: "Packets out", right: true, rank: 7},
	{name: "Errors", right: true, rank: 4}, {name: "Drops", right: true, rank: 4},
}

func monitorInterfaces(s *Shell, ctx context.Context, args []string) error {
	if len(args) > 1 {
		return errors.New("usage: monitor interfaces [<name>]")
	}
	m := newMeter()
	return s.live(ctx, time.Second, func(ctx context.Context) error {
		l, err := client.Get[[]api.Interface](ctx, s.Client, "/v1/interfaces", nil)
		if err != nil {
			return err
		}
		if len(args) == 0 {
			s.printf("%s of %s\n\n", s.paint(bold, "Bandwidth"), s.Host)
			s.interfaceRates(m, l, 16)
			return nil
		}
		for _, i := range l {
			if i.Name == args[0] {
				s.interfaceGraph(m, i)
				return nil
			}
		}
		return fmt.Errorf("there is no interface %s", args[0])
	}, nil)
}

// interfaceGraph fills the screen with one interface.
func (s *Shell) interfaceGraph(m *meter, i api.Interface) {
	columns := cmp.Or(s.columns(), 80) // "| display request" works without a terminal
	now := time.Now()
	s.printf("%s  %s  link %s\n", s.paint(bold, i.Name), i.Description, upDown(i.Carrier))
	for _, d := range []struct {
		title, name    string
		bytes, packets uint64
		color          string
	}{{"In", "in", i.RxBytes, i.RxPackets, green}, {"Out", "out", i.TxBytes, i.TxPackets, blue}} {
		bits := 8 * m.rate(d.name, d.bytes, now)
		pps := m.rate(d.name+" pps", d.packets, now)
		h := m.history[d.name]
		top, sum := 0.0, 0.0
		for _, v := range h {
			top, sum = max(top, v), sum+v
		}
		s.printf("\n%-4s %12s  %10s   average %s, peak %s\n", d.title, si(bits, "bps"), si(pps, "pps"), si(8*sum/float64(max(len(h), 1)), "bps"), si(8*top, "bps"))
		for _, line := range graph(h, min(columns-2, historySize), 6) {
			s.printf("  %s\n", s.paint(d.color, line))
		}
		if i.Hardware != nil && i.Hardware.Speed > 0 {
			s.printf("  %s of %s\n", s.utilization(m, i, "", bits, min(columns-20, historySize-7)), speedName(i.Hardware.Speed))
		}
	}
	s.printf("\n  Errors: %d in, %d out   Drops: %d in, %d out\n", i.RxErrors, i.TxErrors, i.RxDropped, i.TxDropped)
}

// graph draws values as columns over several lines, the highest line first.
func graph(values []float64, columns, height int) []string {
	if len(values) > columns {
		values = values[len(values)-columns:]
	}
	top := 0.0
	for _, v := range values {
		top = max(top, v)
	}
	glyphs := []rune(" ▁▂▃▄▅▆▇█")
	out := make([]string, height)
	for l := range out {
		line := []rune(strings.Repeat(" ", columns-len(values)))
		for _, v := range values {
			level := 0.0
			if top > 0 {
				level = v/top*float64(height) - float64(height-1-l)
			}
			line = append(line, glyphs[int(min(max(level, 0), 1)*8+0.5)])
		}
		out[l] = string(line)
	}
	return out
}

// updateFields are the columns of the live list of sessions.
var updateFields = slices.Insert(slices.Clone(bgpFields), len(bgpFields)-1,
	field{name: "In/s", right: true, rank: 2}, field{name: "Out/s", right: true, rank: 2}, field{name: "Activity", rank: 6})

// bgpRates counts the updates of all families of a session.
func (s *Shell) bgpRates(m *meter, l []*bird.Session) {
	now := time.Now()
	s.sorted(updateFields, each(l, func(b *bird.Session) []string {
		received, sent, key := uint64(0), uint64(0), b.Instance+" "+b.Neighbor
		for _, f := range b.Families {
			received, sent = received+f.UpdatesReceived+f.WithdrawsReceived, sent+f.UpdatesSent+f.WithdrawsSent
		}
		in, out := m.rate(key+" in", received, now), m.rate(key+" out", sent, now)
		updates := []string{none, none}
		if len(b.Families) > 0 {
			updates = []string{fmt.Sprintf("%5.0f", in), fmt.Sprintf("%5.0f", out)}
		}
		cells := s.bgpCells(b)
		cells[4] = pad(cells[4], lastingWidth)
		return append(cells, updates[0], updates[1], s.paint(blue, sparkline(m.history[key+" in"], 12)), cmp.Or(b.Description, none))
	}))
}

// some has as many names as fit on a line, and how many more there are.
func some(title string, names []string, columns int) string {
	if columns == 0 {
		return title + strings.Join(names, ", ")
	}
	for n := min(len(names), columns); n > 0; n-- {
		text := title + strings.Join(names[:n], ", ") + andMore(len(names)-n)
		if width(text) <= columns {
			return text
		}
	}
	return title + fmt.Sprint(len(names))
}

func monitorBGP(s *Shell, ctx context.Context) error {
	m := newMeter()
	return s.live(ctx, refresh, func(ctx context.Context) error {
		l, err := s.sessions(ctx)
		if err != nil {
			return err
		}
		var others []string
		for _, b := range l {
			if b.State != established {
				others = append(others, neighborName(b))
			}
		}
		s.printf("%s on %s: %d of %d established\n", s.paint(bold, "BGP"), s.Host, len(l)-len(others), len(l))
		if len(others) > 0 {
			slices.SortFunc(others, compareCells)
			s.printf("%s\n", s.paint(yellow, some("Not established: ", others, s.columns())))
		}
		s.printf("\n")
		s.bgpRates(m, l)
		return nil
	}, nil)
}

// dashboard is the state of the whole router.
type dashboard struct {
	info       api.Info
	interfaces []api.Interface
	sessions   []*bird.Session
	summary    bird.Summary
	services   []health.Service
	memory     memguard.Status
	filters    []firewall.Filter
	work       []maintenance.Status
	pluggables []netif.Pluggable
	commits    []api.Commit
	warnings   []logs.Entry
	asked      int
	errs       []error
	unknown    []string // what nobody has answered
}

// What the requests of a dashboard are about.
const (
	aboutSystem     = "the system"
	aboutInterfaces = "interfaces"
	aboutSessions   = "BGP sessions"
	aboutRoutes     = "routes"
	aboutFilters    = "firewall filters"
)

// known tells whether there was an answer. Without one, zero means nothing.
func (d dashboard) known(about string) bool { return !slices.Contains(d.unknown, about) }

const (
	patience = 3 * time.Second // nobody likes to wait for a greeting, and a display must react to keys
	atOnce   = 4               // requests, as tiny routers have little to spare
)

// dashboard asks for everything, a few requests at once: one that hangs must not hide what the
// others know. The warnings of the log are optional.
func (s *Shell) dashboard(ctx context.Context, warnings bool) dashboard {
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(s.patience, patience))
	defer cancel()
	var d dashboard
	type ask struct {
		about, path string
		out         any
	}
	// What depends on network cards and on BIRD comes last, as it is most likely to hang.
	asks := []ask{
		{aboutSystem, "/v1/system", &d.info},
		{"services", "/v1/services", &d.services},
		{"memory protection", "/v1/system/memory", &d.memory},
		{"commits", "/v1/config/history", &d.commits},
		{aboutFilters, "/v1/firewall/filters", &d.filters},
		{"pluggable modules", "/v1/pluggables", &d.pluggables},
		{aboutInterfaces, "/v1/interfaces", &d.interfaces},
		{aboutSessions, "/v1/bgp/sessions", &d.sessions},
		{aboutRoutes, "/v1/routes/summary", &d.summary},
		{"maintenance", "/v1/maintenance", &d.work},
	}
	if warnings {
		asks = slices.Insert(asks, len(asks)-4, ask{"warnings", "/v1/logs?level=warning&limit=5", &d.warnings})
	}
	errs, next := make([]error, len(asks)), make(chan int, len(asks))
	for i := range asks {
		errs[i] = errors.New("no answer")
		next <- i
	}
	close(next)
	workers := atOnce
	if s.Client.Noted() {
		workers = 1
	}
	var done []<-chan error
	for range workers {
		done = append(done, supervise.Result("cli", func() error {
			for i := range next {
				errs[i] = s.Client.Do(ctx, "GET", asks[i].path, nil, nil, asks[i].out)
			}
			return nil
		}))
	}
	for _, c := range done {
		<-c
	}
	d.asked = len(asks)
	for i, err := range errs {
		if err != nil {
			d.errs, d.unknown = append(d.errs, err), append(d.unknown, asks[i].about)
		}
	}
	return d
}

// unusedCommit says which configuration is active instead of the newest one.
func unusedCommit(u *engine.Unused) string {
	saved, active := "the newest commit", "no configuration is active"
	if !u.Time.IsZero() {
		saved = "the commit of " + utc(u.Time)
	}
	if !u.Active.IsZero() {
		active = "that of " + utc(u.Active) + " is active"
	}
	return saved + " cannot be used, " + active
}

// problems lists what needs attention.
func (d dashboard) problems() (out []string) {
	if len(d.unknown) > 0 {
		out = append(out, "no answer about "+strings.Join(d.unknown, ", "))
	}
	if t := d.memory.HeldUntil; !t.IsZero() {
		out = append(out, "BGP and RPKI are stopped until "+utc(t)+" because of insufficient memory")
	}
	for _, x := range d.services {
		if !x.Healthy {
			out = append(out, fmt.Sprintf("service %s: %s", x.Name, cmp.Or(x.Problem, "not running")))
		}
	}
	for _, i := range d.interfaces {
		if i.Up && !i.Carrier {
			out = append(out, fmt.Sprintf("interface %s has no link", i.Name))
		}
	}
	for _, b := range d.sessions {
		if b.State != established && !rests(b) {
			out = append(out, strings.TrimSuffix(fmt.Sprintf("BGP %s (AS %d) is in state %s for %s: %s", neighborName(b), b.PeerAS, b.State, age(b.Since), b.LastError), ": "))
		}
	}
	for _, o := range d.pluggables {
		for _, l := range o.Lanes {
			if st := l.RxPower.State(); st != "ok" {
				out = append(out, fmt.Sprintf("%s: received light at %g dBm (%s)", o.Interface, l.RxPower.Value, st))
			}
		}
	}
	if i := d.info; i.MemoryTotal > 0 && i.MemoryFree < i.MemoryTotal/20 {
		out = append(out, fmt.Sprintf("only %d MiB of memory are available", i.MemoryFree>>20))
	}
	if u := d.info.Unused; u != nil {
		out = append(out, unusedCommit(u))
	}
	if f := d.info.Failed; f != nil {
		out = append(out, "version "+f.Version+" was not kept: "+f.Reason)
	}
	if t := d.info.CommitDeadline; !t.IsZero() {
		out = append(out, "the last commit needs confirmation until "+utc(t))
	}
	return out
}

// maintenance is one line, however much is out of service. It is what somebody does on purpose
// and no problem, but has to be seen.
func (d dashboard) maintenance() string {
	if len(d.work) == 0 {
		return ""
	}
	w := d.work[0]
	return strings.TrimSuffix("Maintenance: "+maintained(w.Work)+" for "+duration(time.Since(w.Since))+", "+w.Text, ", ") + andMore(len(d.work)-1)
}

func (d dashboard) routes() string {
	total := map[string]uint64{}
	for _, t := range d.summary.Tables {
		total[t.Family] += t.Networks
	}
	return fmt.Sprintf("%s IPv4, %s IPv6", count(total["inet"]), count(total["inet6"]))
}

func (d dashboard) counts() (linksUp, links, sessionsUp, sessions int) {
	for _, i := range d.interfaces {
		if i.Up {
			links++
			if i.Carrier {
				linksUp++
			}
		}
	}
	for _, b := range d.sessions {
		if rests(b) {
			continue
		}
		sessions++
		if b.State == established {
			sessionsUp++
		}
	}
	return linksUp, links, sessionsUp, sessions
}

// share colors "n of m" by whether anything is missing.
func (s *Shell) share(n, m int, what string) string {
	color := green
	if n < m {
		color = yellow
	}
	return s.paint(color, fmt.Sprintf("%d/%d", n, m)) + " " + what
}

// brief is shown after the login.
func (d dashboard) brief(s *Shell) string {
	i := d.info
	linksUp, links, sessionsUp, sessions := d.counts()
	used := 1 - float64(i.MemoryFree)/float64(max(i.MemoryTotal, 1))
	var in, out float64
	for _, x := range d.interfaces {
		if x.Rates != nil && x.Kind == netif.Ethernet {
			in, out = in+x.Rates.RxBits, out+x.Rates.TxBits
		}
	}
	var b strings.Builder
	if d.known(aboutSystem) {
		fmt.Fprintf(&b, "%s  axion %s, up %s\n", s.paint(bold, i.Hostname), i.Version, duration(time.Duration(i.Uptime)*time.Second))
		fmt.Fprintf(&b, "  cpu %s %3.0f%%   memory %s %3.0f%% of %d MiB\n", s.bar(i.CPUPercent/100, 10), i.CPUPercent, s.bar(used, 10), 100*used, i.MemoryTotal>>20)
	}
	var state []string
	if d.known(aboutInterfaces) {
		state = append(state, fmt.Sprintf("%s, %s in, %s out", s.share(linksUp, links, "links up"), si(in, "bps"), si(out, "bps")))
	}
	if d.known(aboutSessions) {
		state = append(state, s.share(sessionsUp, sessions, "BGP sessions"))
	}
	if d.known(aboutRoutes) {
		state = append(state, d.routes()+" routes")
	}
	if len(state) > 0 {
		fmt.Fprintf(&b, "  %s\n", strings.Join(state, "   "))
	}
	if len(d.commits) > 0 {
		c := d.commits[0]
		fmt.Fprintf(&b, "  last commit %s ago by %s %s\n", duration(time.Since(c.Time)), c.User, s.paint(dim, c.Comment))
	}
	if m := d.maintenance(); m != "" {
		fmt.Fprintf(&b, "  %s\n", s.paint(yellow, m))
	}
	problems := d.problems()
	if len(problems) > 4 {
		fmt.Fprintf(&b, "  %s\n", s.paint(yellow, fmt.Sprintf("! %d problems", len(problems))))
	}
	for n, p := range problems {
		if n == 4 {
			break
		}
		fmt.Fprintf(&b, "  %s\n", s.paint(yellow, "! "+p))
	}
	return b.String()
}

func monitorAll(s *Shell, ctx context.Context) error {
	m := newMeter()
	return s.live(ctx, refresh, func(ctx context.Context) error {
		d := s.dashboard(ctx, true)
		if len(d.errs) == d.asked {
			return d.errs[0]
		}
		s.drawDashboard(m, d)
		if len(d.warnings) > 0 {
			s.heading("Recent warnings")
			for _, e := range d.warnings {
				s.logLine(e)
			}
		}
		return nil
	}, nil)
}

func (s *Shell) heading(text string) { s.printf("\n%s\n", s.paint(bold+";"+cyan, text)) }

func (s *Shell) drawDashboard(m *meter, d dashboard) {
	i := d.info
	if d.known(aboutSystem) {
		s.load(i)
	} else {
		s.printf("%s\n", s.paint(bold, s.Host))
	}
	if m := d.maintenance(); m != "" {
		s.paragraph(s.paint(yellow, m))
	}
	for _, p := range d.problems() {
		s.paragraph(s.paint(yellow, "! "+p))
	}
	// part has a heading and its contents, if they are known.
	part := func(title, about string, contents func()) {
		s.heading(title)
		if d.known(about) {
			contents()
		} else {
			s.printf("%s\n", s.paint(yellow, "No answer."))
		}
	}
	part("Interfaces", aboutInterfaces, func() { s.interfaceRates(m, d.interfaces, 12) })
	if len(d.sessions) > 0 || !d.known(aboutSessions) {
		part("BGP", aboutSessions, func() { s.bgpRates(m, d.sessions) })
	}
	part("Routes", aboutRoutes, func() {
		installed := uint64(0)
		for _, t := range d.summary.Tables {
			installed += t.Installed
		}
		s.printf("%s, %s in the kernel, routing daemon uses %s\n", d.routes(), count(installed), mebibytes(int64(d.summary.Memory)))
	})
	part("Control plane protection", aboutFilters, func() { s.protection(m, d) })
}

// load is the head of the dashboard.
func (s *Shell) load(i api.Info) {
	used := 1 - float64(i.MemoryFree)/float64(max(i.MemoryTotal, 1))
	s.printf("%s  axion %s  up %s\n", s.paint(bold, i.Hostname), i.Version, duration(time.Duration(i.Uptime)*time.Second))
	bar := 20
	if n := s.columns(); n > 0 && n < 110 {
		bar = 8
	}
	load := fmt.Sprintf("cpu  %s %3.0f%%  load %.2f   mem  %s %3.0f%% of %d MiB", s.bar(i.CPUPercent/100, bar), i.CPUPercent, i.Load, s.bar(used, bar), 100*used, i.MemoryTotal>>20)
	if i.SwapTotal > 0 {
		load += fmt.Sprintf("   zram %d MiB", (i.SwapTotal-i.SwapFree)>>20)
	}
	s.paragraph(load)
}

// protection shows what the filter in front of the daemons drops.
func (s *Shell) protection(m *meter, d dashboard) {
	now, dropped, line := time.Now(), 0.0, []string(nil)
	for _, f := range d.filters {
		if f.Name != firewall.ControlPlane {
			continue
		}
		for _, t := range f.Terms {
			r := m.rate("fw "+t.Name, t.Packets, now)
			dropped += r
			if r > 0 {
				line = append(line, fmt.Sprintf("%s %.0f/s", t.Name, r))
			}
		}
	}
	tracked := ""
	if d.known(aboutSystem) {
		tracked = fmt.Sprintf(", %d connections tracked", d.info.Connections)
	}
	if dropped == 0 {
		s.printf("%s%s\n", s.paint(green, "quiet"), tracked)
	} else {
		s.printf("%s %s\n", s.paint(red, fmt.Sprintf("dropping %.0f packets/s:", dropped)), strings.Join(line, ", "))
	}
}
