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
	"github.com/routedbits/axion/internal/features/firewall"
	"github.com/routedbits/axion/internal/health"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/netif"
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
	steady := func(v float64, unit string) string { // the columns must not come and go
		return fmt.Sprintf("%-*s", len("999.99 M"+unit), si(v, unit))
	}
	s.table(func(row func(...any)) {
		row("Interface", "Link", "In", optional(2, "Load in"), optional(3, "pps in"), "Out", optional(2, "Load out"), optional(3, "pps out"), "Errors", "Drops", freeText(4, "Description"))
		for _, i := range l {
			link := s.paint(green, "up")
			if !i.Up {
				link = s.paint(dim, "disabled")
			} else if !i.Carrier {
				link = s.paint(red, "DOWN")
			}
			in, out := 8*m.rate(i.Name+" in", i.RxBytes, now), 8*m.rate(i.Name+" out", i.TxBytes, now)
			pin, pout := m.rate(i.Name+" pin", i.RxPackets, now), m.rate(i.Name+" pout", i.TxPackets, now)
			problem := func(name string, total uint64) string {
				text := count(total)
				if m.rate(i.Name+name, total, now) > 0 {
					return s.paint(red, text)
				}
				return text
			}
			row(i.Name, link, steady(in, "bps"), s.utilization(m, i, i.Name+" in", in, columns), steady(pin, ""), steady(out, "bps"), s.utilization(m, i, i.Name+" out", out, columns), steady(pout, ""),
				problem(" errors", i.RxErrors+i.TxErrors), problem(" drops", i.RxDropped+i.TxDropped), i.Description)
		}
	})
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
	columns, _ := size(s.screen)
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

// order lists sessions that need attention first.
func order(l []*bird.Session) []*bird.Session {
	out := slices.Clone(l)
	rank := func(b *bird.Session) int {
		switch b.State {
		case established:
			return 1
		case "Passive", "Down":
			return 2
		}
		return 0
	}
	slices.SortStableFunc(out, func(a, b *bird.Session) int { return cmp.Compare(rank(a), rank(b)) })
	return out
}

func (s *Shell) bgpRates(m *meter, l []*bird.Session) {
	now := time.Now()
	s.table(func(row func(...any)) {
		row("Neighbor", "AS", "State", optional(3, "For"), "Family", optional(1, "Received"), "Active", optional(4, "Advertised"), "In/s", "Out/s", optional(5, "Activity"), freeText(6, "Description"))
		for _, b := range order(l) {
			if len(b.Families) == 0 {
				row(b.Neighbor, b.PeerAS, s.state(b), age(b.Since), "", "", "", "", "", "", "", b.Description)
			}
			for i, f := range b.Families {
				key := b.Instance + " " + b.Neighbor + " " + f.Name
				in := m.rate(key+" in", f.UpdatesReceived+f.WithdrawsReceived, now)
				out := m.rate(key+" out", f.UpdatesSent+f.WithdrawsSent, now)
				head := []any{b.Neighbor, b.PeerAS, s.state(b), age(b.Since)}
				if i > 0 {
					head = []any{"", "", "", ""}
				}
				row(append(head, f.Name, count(f.Imported+f.Filtered), count(f.Active), count(f.Exported), fmt.Sprintf("%.0f", in), fmt.Sprintf("%.0f", out),
					s.paint(blue, sparkline(m.history[key+" in"], 12)), b.Description)...)
			}
		}
	})
}

func monitorBGP(s *Shell, ctx context.Context) error {
	m := newMeter()
	return s.live(ctx, refresh, func(ctx context.Context) error {
		l, err := s.sessions(ctx)
		if err != nil {
			return err
		}
		up := 0
		for _, b := range l {
			if b.State == established {
				up++
			}
		}
		s.printf("%s on %s: %d of %d established\n\n", s.paint(bold, "BGP"), s.Host, up, len(l))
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
	asked      int
	errs       []error
}

func (s *Shell) dashboard(ctx context.Context) dashboard {
	var d dashboard
	get := func(path string, out any) {
		d.asked++
		if err := s.Client.Do(ctx, "GET", path, nil, nil, out); err != nil {
			d.errs = append(d.errs, err)
		}
	}
	get("/v1/system", &d.info)
	get("/v1/interfaces", &d.interfaces)
	get("/v1/bgp/sessions", &d.sessions)
	get("/v1/routes/summary", &d.summary)
	get("/v1/services", &d.services)
	get("/v1/system/memory", &d.memory)
	get("/v1/firewall/filters", &d.filters)
	get("/v1/maintenance", &d.work)
	get("/v1/pluggables", &d.pluggables)
	get("/v1/config/history", &d.commits)
	return d
}

// problems lists what needs attention.
func (d dashboard) problems() (out []string) {
	if t := d.memory.HeldUntil; !t.IsZero() {
		out = append(out, "BGP and RPKI are stopped until "+t.Local().Format(time.TimeOnly)+" for want of memory")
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
		if b.State != established && b.State != "Passive" && b.State != "Down" {
			out = append(out, strings.TrimSuffix(fmt.Sprintf("BGP %s (AS %d) is in state %s for %s: %s", b.Neighbor, b.PeerAS, b.State, age(b.Since), b.LastError), ": "))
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
	if t := d.info.CommitDeadline; !t.IsZero() {
		out = append(out, "the last commit needs confirmation until "+t.Local().Format(time.TimeOnly))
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
	out := strings.TrimSuffix("Maintenance: "+maintained(w.Work)+" for "+duration(time.Since(w.Since))+", "+w.Text, ", ")
	if n := len(d.work) - 1; n > 0 {
		out += fmt.Sprintf("; and %d more", n)
	}
	return out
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
		if b.State == "Passive" || b.State == "Down" {
			continue // waits for others or is disabled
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
	if i.Hostname == "" {
		return "" // not even that worked, commands will tell why
	}
	linksUp, links, sessionsUp, sessions := d.counts()
	used := 1 - float64(i.MemoryFree)/float64(max(i.MemoryTotal, 1))
	var in, out float64
	for _, x := range d.interfaces {
		if x.Rates != nil && x.Kind == netif.Ethernet {
			in, out = in+x.Rates.RxBits, out+x.Rates.TxBits
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s  axion %s, up %s\n", s.paint(bold, i.Hostname), i.Version, duration(time.Duration(i.Uptime)*time.Second))
	fmt.Fprintf(&b, "  cpu %s %3.0f%%   memory %s %3.0f%% of %d MiB\n", s.bar(i.CPUPercent/100, 10), i.CPUPercent, s.bar(used, 10), 100*used, i.MemoryTotal>>20)
	fmt.Fprintf(&b, "  %s, %s in, %s out   %s   %s routes\n", s.share(linksUp, links, "links up"), si(in, "bps"), si(out, "bps"), s.share(sessionsUp, sessions, "BGP sessions"), d.routes())
	if len(d.commits) > 0 {
		c := d.commits[0]
		fmt.Fprintf(&b, "  last commit %s ago by %s %s\n", duration(time.Since(c.Time)), c.User, s.paint(dim, c.Comment))
	}
	if m := d.maintenance(); m != "" {
		fmt.Fprintf(&b, "  %s\n", s.paint(yellow, m))
	}
	problems := d.problems()
	for n, p := range problems {
		if n == 4 {
			fmt.Fprintf(&b, "  %s\n", s.paint(yellow, fmt.Sprintf("! and %d more", len(problems)-n)))
			break
		}
		fmt.Fprintf(&b, "  %s\n", s.paint(yellow, "! "+p))
	}
	return b.String()
}

func monitorAll(s *Shell, ctx context.Context) error {
	m := newMeter()
	return s.live(ctx, refresh, func(ctx context.Context) error {
		d := s.dashboard(ctx)
		if len(d.errs) == d.asked {
			return d.errs[0]
		}
		s.drawDashboard(m, d)
		q := "/v1/logs?level=warning&limit=5"
		if l, err := client.Get[[]logs.Entry](ctx, s.Client, q, nil); err == nil && len(l) > 0 {
			s.heading("Recent warnings")
			for _, e := range l {
				s.logLine(e)
			}
		}
		return nil
	}, nil)
}

func (s *Shell) heading(text string) { s.printf("\n%s\n", s.paint(bold+";"+cyan, text)) }

func (s *Shell) drawDashboard(m *meter, d dashboard) {
	i := d.info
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
	if m := d.maintenance(); m != "" {
		s.paragraph(s.paint(yellow, m))
	}
	for _, p := range d.problems() {
		s.paragraph(s.paint(yellow, "! "+p))
	}
	s.heading("Interfaces")
	s.interfaceRates(m, d.interfaces, 12)
	if len(d.sessions) > 0 {
		s.heading("BGP")
		s.bgpRates(m, d.sessions)
	}
	s.heading("Routes")
	installed := uint64(0)
	for _, t := range d.summary.Tables {
		installed += t.Installed
	}
	s.printf("%s, %s in the kernel, routing daemon uses %s\n", d.routes(), count(installed), mebibytes(int64(d.summary.Memory)))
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
	s.heading("Control plane protection")
	if dropped == 0 {
		s.printf("%s, %d connections tracked\n", s.paint(green, "quiet"), i.Connections)
	} else {
		s.printf("%s %s\n", s.paint(red, fmt.Sprintf("dropping %.0f packets/s:", dropped)), strings.Join(line, ", "))
	}
}
