package collector_test

import (
	"context"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/apitest"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/metrics"
)

const examples = "../../examples/grafana/"

// described has sessions with everything that a session can have.
type described struct{ *apitest.Machine }

func (d described) Sessions(ctx context.Context) ([]*bird.Session, error) {
	l, err := d.Machine.Sessions(ctx)
	for _, s := range l {
		s.Description, s.Since = "Transit", time.Now().Format(time.RFC3339)
		for _, f := range s.Families {
			f.Limit = 1000
			f.Limits = append(f.Limits, &bird.Limit{Name: "receive", Routes: 2000}, &bird.Limit{Name: "export", Routes: 10})
		}
	}
	return l, err
}

func (d described) Info() (api.Info, error) {
	i, err := d.Machine.Info()
	i.Kernel = "6.18.1"
	return i, err
}

// exported is what a router sends: its metrics, and which labels they have.
type exported map[string]struct {
	kind   string
	labels []string
}

func whatRoutersSend(t *testing.T) exported {
	t.Helper()
	s, m := sources(t)
	s.Routing, s.Platform = described{m}, described{m}
	out := exported{}
	for _, f := range s.Collect(context.Background()).Families {
		x := out[f.Name]
		x.kind = f.Type
		for _, sample := range f.Samples {
			for _, l := range sample.Labels {
				x.labels = append(x.labels, l.Name)
			}
		}
		out[f.Name] = x
	}
	return out
}

var (
	selector  = regexp.MustCompile(`(axion_\w+)(\{(?:[^}"]|"[^"]*")*\})?`)
	matcher   = regexp.MustCompile(`(\w+)\s*(?:=~|!~|!=|=)\s*"`)
	grouping  = regexp.MustCompile(`\b(?:by|on|without|ignoring|group_left|group_right)\s*\(([^)]*)\)`)
	joined    = regexp.MustCompile(`"where", " "((?:, "\w+")+)`)
	word      = regexp.MustCompile(`\w+`)
	counting  = regexp.MustCompile(`\b(?:rate|increase)\((axion_\w+)`)
	template  = regexp.MustCompile(`\{\{\s*(?:\$labels)?\.?(\w+)\s*\}\}|\$labels\.(\w+)`)
	column    = regexp.MustCompile(`^(?:Time|Value(?: #([A-Z]))?)$`)
	everyone  = []string{"site", "instance"}                       // of the whole router, see docs/grafana.md
	ownLabels = []string{"problem", "where", "what", "vrf", "who"} // made by the expressions themselves
)

// check finds metrics and labels in an expression that no router sends, and returns
// the labels that its result can have.
func (e exported) check(t *testing.T, where, expr string, texts ...string) []string {
	t.Helper()
	labels := slices.Concat(everyone, ownLabels)
	for _, m := range selector.FindAllStringSubmatch(expr, -1) {
		x, ok := e[m[1]]
		if !ok {
			t.Errorf("%s: no router sends %s", where, m[1])
		}
		for _, l := range matcher.FindAllStringSubmatch(m[2], -1) {
			if !slices.Contains(x.labels, l[1]) && !slices.Contains(everyone, l[1]) {
				t.Errorf("%s: %s has no label %s", where, m[1], l[1])
			}
		}
		labels = append(labels, x.labels...)
	}
	for _, m := range counting.FindAllStringSubmatch(expr, -1) {
		if e[m[1]].kind != metrics.Counter {
			t.Errorf("%s: %s does not count", where, m[1])
		}
	}
	var used []string
	for _, pattern := range []*regexp.Regexp{grouping, joined} {
		for _, m := range pattern.FindAllStringSubmatch(expr, -1) {
			used = append(used, word.FindAllString(m[1], -1)...)
		}
	}
	for _, text := range texts {
		for _, m := range template.FindAllStringSubmatch(text, -1) {
			if l := m[1] + m[2]; l != "end" {
				used = append(used, l)
			}
		}
	}
	for _, l := range used {
		if !slices.Contains(labels, l) {
			t.Errorf("%s: nothing has the label %s", where, l)
		}
	}
	return labels
}

// checkLogs finds labels that the logs in Loki do not have.
func checkLogs(t *testing.T, where, expr string) {
	t.Helper()
	streams, _, _ := strings.Cut(expr, "}")
	for _, l := range matcher.FindAllStringSubmatch(streams, -1) {
		if !slices.Contains([]string{"job", "instance", "source", "level", "site"}, l[1]) { // see telemetry.Loki
			t.Errorf("%s: logs have no label %s", where, l[1])
		}
	}
}

// samePanel is what Grafana calls the result of another panel.
const samePanel = "-- Dashboard --"

type source struct{ Type, UID string }

type target struct {
	RefID, Expr, LegendFormat string
	Datasource                source
	PanelID                   int // of a panel of the same dashboard, whose result is used
}

type panel struct {
	ID              int
	Type, Title     string
	Datasource      source
	Targets         []target
	Panels          []panel
	Transformations []struct {
		ID      string
		Options struct{ RenameByName map[string]string }
	}
}

type dashboard struct {
	Panels     []panel
	Templating struct {
		List []struct {
			Name, Type string
			Query      any
		}
	}
	Annotations struct {
		List []struct {
			Name, Expr, TitleFormat, TextFormat string
			Datasource                          source
		}
	}
}

func readDashboard(t *testing.T, name string) (d dashboard, panels []panel) {
	t.Helper()
	b, err := os.ReadFile(examples + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(name, err)
	}
	for _, p := range d.Panels {
		panels = append(append(panels, p), p.Panels...)
	}
	return d, panels
}

var dashboards = []string{"axion-fleet.json", "axion-router.json", "axion-peering.json", "axion-neighbor.json"}

// TestDashboards: a metric that gets another name must not leave an empty panel
// behind, which looks as if nothing was wrong.
func TestDashboards(t *testing.T) {
	sent := whatRoutersSend(t)
	for _, name := range dashboards {
		d, panels := readDashboard(t, name)
		queries := 0
		for _, p := range panels {
			where := name + ": " + p.Title
			if !slices.Contains([]string{"row", "stat", "table", "timeseries", "state-timeline", "logs"}, p.Type) {
				t.Errorf("%s: %s may not come with Grafana", where, p.Type)
			}
			labels, refs := slices.Clone(ownLabels), []string{}
			for _, q := range p.Targets {
				refs = append(refs, q.RefID)
				if q.Datasource.UID == samePanel {
					continue // see TestPanelsAndAlertsAgree
				}
				if q.Datasource != p.Datasource || !slices.Contains([]string{"${datasource}", "${loki}"}, q.Datasource.UID) {
					t.Errorf("%s: the source of the data is fixed: %v", where, q.Datasource)
				}
				if q.Datasource.Type == "prometheus" {
					labels = append(labels, sent.check(t, where, q.Expr, q.LegendFormat)...)
					queries++
				} else {
					checkLogs(t, where, q.Expr)
				}
			}
			for _, x := range p.Transformations {
				for _, ref := range refs {
					if x.ID == "organize" && len(refs) > 1 && x.Options.RenameByName["Value #"+ref] == "" {
						t.Errorf("%s: the column of query %s has no name", where, ref)
					}
				}
				for from := range x.Options.RenameByName {
					if m := column.FindStringSubmatch(from); m != nil && (m[1] == "" || slices.Contains(refs, m[1])) {
						continue
					}
					if !slices.Contains(labels, from) {
						t.Errorf("%s: nothing fills the column %s", where, from)
					}
				}
			}
		}
		if queries < 10 {
			t.Errorf("%s has only %d queries", name, queries)
		}
		for _, a := range d.Annotations.List {
			switch a.Datasource.Type {
			case "prometheus":
				sent.check(t, name+": "+a.Name, a.Expr, a.TitleFormat, a.TextFormat)
				// Instead of a label that is missing, Grafana shows its name.
				if a.TextFormat != "{{instance}}: {{where}}" {
					t.Errorf("%s: %s: %q may have empty labels", name, a.Name, a.TextFormat)
				}
			case "loki":
				checkLogs(t, name+": "+a.Name, a.Expr)
			}
		}
		for _, v := range d.Templating.List {
			if q, ok := v.Query.(map[string]any); ok {
				expr, _ := q["query"].(string)
				m := regexp.MustCompile(`^label_values\((.*), (\w+)\)$`).FindStringSubmatch(expr)
				if m == nil {
					t.Errorf("%s: variable %s: %q", name, v.Name, expr)
					continue
				}
				if !slices.Contains(sent.check(t, name+": variable "+v.Name, m[1]), m[2]) {
					t.Errorf("%s: variable %s: no label %s", name, v.Name, m[2])
				}
			}
		}
	}
}

type alert struct{ name, expr, severity, text string }

func alerts(t *testing.T) (out []alert) {
	t.Helper()
	b, err := os.ReadFile(examples + "axion-alerts.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range strings.Split(string(b), "- alert: ")[1:] {
		var a alert
		a.name, a.text, _ = strings.Cut(part, "\n")
		for l := range strings.Lines(a.text) {
			key, v, _ := strings.Cut(strings.TrimSpace(l), ": ")
			switch key {
			case "expr":
				a.expr = v
			case "severity":
				a.severity = v
			}
		}
		out = append(out, a)
	}
	if len(out) < 20 {
		t.Fatalf("found only %d alerts", len(out))
	}
	return out
}

func TestAlerts(t *testing.T) {
	sent := whatRoutersSend(t)
	page, err := os.ReadFile("../../docs/grafana.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range alerts(t) {
		sent.check(t, a.name, a.expr)
		// An alert has the labels of the first metric only.
		if first := selector.FindString(a.expr); first != "" {
			sent.check(t, a.name, first, a.text)
		}
		if !strings.Contains(string(page), "| `"+a.name+"` |") {
			t.Errorf("docs/grafana.md does not explain %s", a.name)
		}
	}
}

// TestPanelsAndAlertsAgree: what sends an alert is in the list of the dashboards, and
// the other way around. Those about BGP list only problems of BGP.
func TestPanelsAndAlertsAgree(t *testing.T) {
	selection := strings.NewReplacer(`site=~"$site",instance=~"$router",`, "", `{site=~"$site",instance=~"$router"}`, "")
	severities := map[string]string{"critical": "3", "warning": "2", "info": "1"}
	all := alerts(t)
	for _, name := range dashboards {
		want := slices.DeleteFunc(slices.Clone(all), func(a alert) bool {
			routerWide := a.name == "AxionBgpNoTransit" || a.name == "AxionBgpHeld"
			switch name {
			case "axion-peering.json":
				return !strings.HasPrefix(a.name, "AxionBgp")
			case "axion-neighbor.json":
				return !strings.HasPrefix(a.name, "AxionBgp") || routerWide
			}
			return false
		})
		_, panels := readDashboard(t, name)
		i := slices.IndexFunc(panels, func(p panel) bool { return p.Title == "Needs attention" })
		if i < 0 {
			t.Fatalf("%s has no list of problems", name)
		}
		whole := panels[i].Targets[0].Expr
		list := selection.Replace(whole)
		for _, a := range want {
			if !strings.Contains(list, "(("+a.expr+") * 0 + "+severities[a.severity]+")") {
				t.Errorf("%s does not list %s with the same expression and severity", name, a.name)
			}
		}
		// Other panels count the problems.
		for _, p := range panels {
			for _, q := range p.Targets {
				if q.Datasource.UID == samePanel && q.PanelID != panels[i].ID {
					t.Errorf("%s: %s does not count the list of problems", name, p.Title)
				}
				if strings.Contains(q.Expr, `"problem", "`) && !strings.Contains(q.Expr, whole) {
					t.Errorf("%s: %s has another list of problems", name, p.Title)
				}
			}
		}
		if n := strings.Count(list, `"problem", "`); n != len(want) {
			t.Errorf("%s lists %d kinds of problems, there are %d alerts", name, n, len(want))
		}
	}
}
