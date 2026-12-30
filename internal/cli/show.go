package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/jvoss/axion/internal/api"
	"github.com/jvoss/axion/internal/bird"
	"github.com/jvoss/axion/internal/client"
	"github.com/jvoss/axion/internal/config"
	"github.com/jvoss/axion/internal/features/firewall"
	"github.com/jvoss/axion/internal/health"
	"github.com/jvoss/axion/internal/logs"
	"github.com/jvoss/axion/internal/netif"
)

const established = "Established"

// age turns a time of the router into the time since then. Both ends of the
// API have about the same time, or the console would not be on the router.
func age(stamp string) string {
	t, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return stamp
	}
	return duration(time.Since(t))
}

// duration is short and precise enough: 12d3h, 3h5m, 5m12s.
func duration(d time.Duration) string {
	s := int(max(d, 0).Seconds())
	switch {
	case s >= 86400:
		return fmt.Sprintf("%dd%dh", s/86400, s%86400/3600)
	case s >= 3600:
		return fmt.Sprintf("%dh%dm", s/3600, s%3600/60)
	case s >= 60:
		return fmt.Sprintf("%dm%ds", s/60, s%60)
	}
	return fmt.Sprintf("%ds", s)
}

// count writes a large number with separators.
func count(n uint64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func mebibytes(n int64) string { return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20)) }

func (s *Shell) state(b *bird.Session) string {
	switch b.State {
	case established:
		return s.paint(green, "Established")
	case "Passive":
		return s.paint(cyan, b.State)
	case "Down":
		return s.paint(dim, b.State)
	}
	return s.paint(red, b.State)
}

func (s *Shell) sessions(ctx context.Context) ([]*bird.Session, error) {
	return client.Get[[]*bird.Session](ctx, s.Client, "/v1/bgp/sessions", nil)
}

func completeNeighbor(s *Shell, ctx context.Context, _ []string) (out []config.Candidate) {
	l, _ := s.sessions(ctx) // only a convenience
	for _, b := range l {
		out = append(out, config.Candidate{Word: b.Neighbor, Help: strings.TrimSpace(fmt.Sprintf("AS%d %s", b.PeerAS, b.Description))})
	}
	return append(out, config.Candidate{Word: "<address>", Help: "Address of the neighbor"})
}

var bgpOptions = options{instanceOption}

func showBGP(s *Shell, ctx context.Context, args []string) error {
	o, neighbor, err := bgpOptions.parse(args, 1)
	if err != nil {
		return err
	}
	all, err := s.sessions(ctx)
	if err != nil {
		return err
	}
	var l []*bird.Session
	for _, b := range all {
		if _, limited := o["instance"]; (!limited || b.Instance == o["instance"]) && (len(neighbor) == 0 || sameAddress(b.Neighbor, neighbor[0])) {
			l = append(l, b)
		}
	}
	if len(neighbor) == 0 {
		s.bgpTable(l)
		return nil
	}
	if len(l) == 0 {
		return fmt.Errorf("there is no neighbor %s", neighbor[0])
	}
	for _, b := range l {
		s.bgpDetail(b)
	}
	return nil
}

func sameAddress(neighbor, address string) bool {
	n, _, _ := strings.Cut(neighbor, "%")
	a, err := netip.ParseAddr(address)
	return n == address || err == nil && n == a.WithZone("").String()
}

func instances(l []*bird.Session) bool {
	for _, b := range l {
		if b.Instance != "" {
			return true
		}
	}
	return false
}

func (s *Shell) bgpTable(l []*bird.Session) {
	withInstance := instances(l)
	s.table(func(row func(...any)) {
		line := func(instance string, cells ...any) {
			if withInstance {
				cells = append([]any{cmp.Or(instance, "-")}, cells...)
			}
			row(cells...)
		}
		line("Instance", "Neighbor", "AS", "State", "For", "Family", "Received", "Active", "Advertised", "Description")
		for _, b := range l {
			if len(b.Families) == 0 {
				line(b.Instance, b.Neighbor, b.PeerAS, s.state(b), age(b.Since), "", "", "", "", b.Description)
			}
			for i, f := range b.Families {
				if i > 0 {
					line(" ", "", "", "", "", f.Name, f.Imported+f.Filtered, f.Active, f.Exported)
					continue
				}
				line(b.Instance, b.Neighbor, b.PeerAS, s.state(b), age(b.Since), f.Name, f.Imported+f.Filtered, f.Active, f.Exported, b.Description)
			}
		}
	})
	for _, b := range l {
		if b.LastError != "" && b.State != established {
			s.printf("%s: last error: %s\n", b.Neighbor, s.paint(yellow, b.LastError))
		}
	}
}

func (s *Shell) bgpDetail(b *bird.Session) {
	s.printf("%s, AS %d, %s for %s\n", s.paint(bold, b.Neighbor), b.PeerAS, s.state(b), age(b.Since))
	s.table(func(row func(...any)) {
		for _, x := range [][2]string{
			{"Description", b.Description}, {"Instance", b.Instance}, {"Local address", b.LocalAddress}, {"Local AS", fmt.Sprint(b.LocalAS)},
			{"Router ID", b.PeerID}, {"Session", b.Kind}, {"Hold timer", b.HoldTimer}, {"Keepalive timer", b.KeepaliveTimer},
			{"Capabilities", strings.Join(b.Capabilities, ", ")}, {"Last error", b.LastError},
		} {
			if x[1] != "" {
				row("  "+x[0]+":", x[1])
			}
		}
	})
	s.table(func(row func(...any)) {
		row("  Family", "Accepted", "Rejected", "Active", "Advertised", "Limit", "Updates in", "Withdraws in", "Updates out", "Withdraws out")
		for _, f := range b.Families {
			limit := "-"
			if f.Limit > 0 {
				limit = count(f.Limit)
			}
			row("  "+f.Name, f.Imported, f.Filtered, f.Active, f.Exported, limit, f.UpdatesReceived, f.WithdrawsReceived, f.UpdatesSent, f.WithdrawsSent)
		}
	})
}

var clearOptions = options{{name: "soft", help: "Keep the session and only exchange the routes again"}, instanceOption}

func clearBGP(s *Shell, ctx context.Context, args []string) error {
	o, neighbor, err := clearOptions.parse(args, 1)
	if err != nil {
		return err
	}
	if len(neighbor) != 1 {
		return errors.New("usage: clear bgp <neighbor> [soft] [instance <instance>]")
	}
	soft := o["soft"] != ""
	if !soft && !s.Confirm("This interrupts the session. Continue?") {
		return nil
	}
	return s.Client.Do(ctx, "POST", "/v1/bgp/clear", nil, api.ClearRequest{Instance: o["instance"], Neighbor: neighbor[0], Soft: soft}, nil)
}

var routeOptions = options{{name: "neighbor", value: "<address>", help: "Routes from a BGP neighbor", dynamic: completeNeighbor}, instanceOption}

var completeRoute = hint("<address|prefix>", "Best match for an address, or an exact prefix")

func showRoute(s *Shell, ctx context.Context, args []string) error {
	o, dest, err := routeOptions.parse(args, 1)
	if err != nil {
		return err
	}
	r, err := s.Client.Routes(ctx, o["instance"], strings.Join(dest, ""), o["neighbor"], 0)
	if err != nil {
		return err
	}
	s.table(func(row func(...any)) {
		row("", "Prefix", "Protocol", "Pref", "Next hop", "LocPref", "MED", "AS path")
		for _, x := range r.Routes {
			mark := ""
			if x.Active {
				mark = s.paint(green, "*")
			}
			hops := x.NextHops
			if x.Type != "unicast" {
				hops = []string{x.Type}
			}
			row(mark, x.Prefix, x.Protocol, x.Preference, strings.Join(hops, ", "), x.LocalPref, x.MED, strings.TrimSpace(x.ASPath+" "+x.Origin))
		}
	})
	if r.Truncated {
		s.printf("Only the first %d routes are shown.\n", len(r.Routes))
	}
	return nil
}

func showRouteSummary(s *Shell, ctx context.Context) error {
	x, err := client.Get[bird.Summary](ctx, s.Client, "/v1/routes/summary", nil)
	if err != nil {
		return err
	}
	s.table(func(row func(...any)) {
		row("Instance", "Family", "Destinations", "Routes", "In the kernel")
		for _, t := range x.Tables {
			row(cmp.Or(t.Instance, "default"), t.Family, count(t.Networks), count(t.Routes), count(t.Installed))
		}
	})
	s.printf("Memory of the routing daemon: %s\n", mebibytes(int64(x.Memory)))
	return nil
}

func showNeighbors(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]netif.Neighbor](ctx, s.Client, "/v1/neighbors", nil)
	if err != nil {
		return err
	}
	s.table(func(row func(...any)) {
		row("Address", "MAC address", "Interface", "Instance", "State")
		for _, n := range l {
			row(n.Address, cmp.Or(n.MAC, "-"), n.Interface, cmp.Or(n.Instance, "default"), n.State)
		}
	})
	return nil
}

func showServices(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]health.Service](ctx, s.Client, "/v1/services", nil)
	if err != nil {
		return err
	}
	s.table(func(row func(...any)) {
		row("Service", "State", "PID", "Uptime", "Restarts", "Memory", "Swapped", "CPU time")
		for _, x := range l {
			state := s.paint(green, "healthy")
			if !x.Healthy {
				state = s.paint(red, cmp.Or(x.Problem, "not running"))
			}
			row(x.Name, state, x.PID, duration(time.Duration(x.Uptime)*time.Second), x.Restarts, mebibytes(x.Memory), mebibytes(x.Swapped), fmt.Sprintf("%.1fs", x.CPU))
		}
	})
	return nil
}

func completeService(s *Shell, _ context.Context, args []string) []config.Candidate {
	if len(args) > 0 {
		return nil
	}
	return []config.Candidate{{Word: health.Bird, Help: "Routing daemon; all BGP sessions restart"}, {Word: health.Axion, Help: "Management daemon; routing continues"}}
}

func restartService(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: request system service restart <service>")
	}
	return s.confirmed(ctx, fmt.Sprintf("Restart %s?", args[0]), "/v1/services/"+url.PathEscape(args[0])+"/restart")
}

func showFirewall(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]firewall.Counter](ctx, s.Client, "/v1/firewall/counters", nil)
	if err != nil {
		return err
	}
	s.table(func(row func(...any)) {
		row("Filter", "Term", "Packets", "Bytes")
		for _, c := range l {
			row(c.Filter, c.Term, c.Packets, c.Bytes)
		}
	})
	if i, err := client.Get[api.Info](ctx, s.Client, "/v1/system", nil); err == nil && i.ConnectionsMax > 0 {
		s.printf("Tracked connections: %d of %d\n", i.Connections, i.ConnectionsMax)
	}
	return nil
}

// showText prints an answer as it is.
func showText(path string) func(*Shell, context.Context) error {
	return func(s *Shell, ctx context.Context) error {
		return s.Client.Do(ctx, "GET", path, nil, nil, s.Out)
	}
}

func completeCard(s *Shell, ctx context.Context, args []string) (out []config.Candidate) {
	if len(args) > 0 {
		return nil
	}
	l, _ := client.Get[[]api.Interface](ctx, s.Client, "/v1/interfaces", nil) // only a convenience
	for _, i := range l {
		out = append(out, config.Candidate{Word: i.Name, Help: i.Description})
	}
	return out
}

func showOptics(s *Shell, ctx context.Context, args []string) error {
	if len(args) > 1 {
		return errors.New("usage: show interfaces optics [<name>]")
	}
	l, err := client.Get[[]netif.Optics](ctx, s.Client, "/v1/optics", nil)
	if err != nil {
		return err
	}
	shown := false
	for _, o := range l {
		if len(args) > 0 && args[0] != o.Interface {
			continue
		}
		shown = true
		s.printf("%s: %s %s %s, serial number %s", s.paint(bold, o.Interface), o.Type, o.Vendor, o.Part, o.Serial)
		if o.Wavelength > 0 {
			s.printf(", %g nm", o.Wavelength)
		}
		s.printf("\n")
		s.table(func(row func(...any)) {
			row("  ", "Value", "State", "Low alarm", "Low warning", "High warning", "High alarm")
			reading := func(name, unit string, r netif.Reading) {
				state := map[string]string{"ok": s.paint(green, "ok"), "warning": s.paint(yellow, "warning"), "alarm": s.paint(red, "ALARM")}[r.State()]
				cells := []any{"  " + name, fmt.Sprintf("%g %s", r.Value, unit), state}
				if m := r.Limits; m != nil {
					cells = append(cells, m.LowAlarm, m.LowWarning, m.HighWarning, m.HighAlarm)
				}
				row(cells...)
			}
			if o.Temperature != nil {
				reading("Temperature", "°C", *o.Temperature)
			}
			if o.Voltage != nil {
				reading("Voltage", "V", *o.Voltage)
			}
			for i, x := range o.Lanes {
				lane := ""
				if len(o.Lanes) > 1 {
					lane = fmt.Sprintf(" %d", i+1)
				}
				reading("Received power"+lane, "dBm", x.RxPower)
				reading("Transmitted power"+lane, "dBm", x.TxPower)
				reading("Laser bias"+lane, "mA", x.Bias)
			}
		})
	}
	if !shown {
		s.printf("No transceiver with readable data was found.\n")
	}
	return nil
}

var logOptions = options{
	{name: "last", value: "<count>", help: "Number of messages (default: 200)"},
	{name: "source", value: "<source>", help: "Only messages from kernel, firewall, bird, axion, ...",
		dynamic: func(*Shell, context.Context, []string) (out []config.Candidate) {
			for _, x := range [][2]string{{logs.Kernel, "Kernel"}, {logs.Firewall, "Packets logged by the firewall"}, {logs.Bird, "Routing daemon"}, {logs.Axion, "Management daemon"}, {"<source>", "Another program"}} {
				out = append(out, config.Candidate{Word: x[0], Help: x[1]})
			}
			return out
		}},
	{name: "level", value: "<level>", help: "This level and more severe ones", choices: logs.LevelNames},
	{name: "since", value: "<duration|time>", help: "Such as 10m or 2026-01-31T12:00:00Z"},
	{name: "match", value: "<pattern>", help: "Regular expression"},
}

func logQuery(args []string, def string) (url.Values, error) {
	o, _, err := logOptions.parse(args, 0)
	if err != nil {
		return nil, err
	}
	q := url.Values{"limit": {cmp.Or(o["last"], def)}}
	for _, name := range []string{"source", "level", "since", "match"} {
		if v := o[name]; v != "" {
			q.Set(name, v)
		}
	}
	return q, nil
}

func (s *Shell) logLine(e logs.Entry) {
	color := map[bool]string{true: red, false: ""}[e.Level <= logs.Error]
	switch e.Level {
	case logs.Warning:
		color = yellow
	case logs.Debug:
		color = dim
	}
	level := fmt.Sprintf("%-7s", e.Level)
	if color != "" {
		level = s.paint(color, level)
	}
	s.printf("%s %s %s %s\n", s.paint(dim, e.Time.Local().Format("Jan _2 15:04:05.000")), level, s.paint(cyan, fmt.Sprintf("%-8s", e.Source)), e.Message)
}

func showLog(s *Shell, ctx context.Context, args []string) error {
	q, err := logQuery(args, "200")
	if err != nil {
		return err
	}
	l, err := client.Get[[]logs.Entry](ctx, s.Client, "/v1/logs", q)
	for _, e := range l {
		s.logLine(e)
	}
	return err
}

func monitorLog(s *Shell, ctx context.Context, args []string) error {
	q, err := logQuery(args, "10")
	if err != nil {
		return err
	}
	q.Set("follow", "1")
	return client.Stream(ctx, s.Client, "GET", "/v1/logs", q, nil, func(e logs.Entry) error { s.logLine(e); return nil })
}
