// Package docs has the manual, which the command line shows with "help".
package docs

import (
	"embed"
	"slices"
	"strings"
)

//go:embed *.md
var files embed.FS

// Page is a page of the manual, in Markdown.
type Page struct {
	Name  string // such as "bgp"
	Title string
	Group string // the topic that it belongs to, such as "Routing"
	Text  string
}

// groups has the pages in the order of the manual, like build/site/SUMMARY.md.
// Pages that are missing here come last.
var groups = []struct {
	title string
	pages []string
}{
	{"Getting started", []string{"getting-started", "containerlab", "command-line", "configuration-management", "tasks", "examples"}},
	{"System management", []string{"management", "certificates", "backup"}},
	{"Interfaces", []string{"interfaces", "addresses", "bridges", "tunnels"}},
	{"Routing", []string{"static", "bgp", "policy", "routes", "vrf"}},
	{"Security", []string{"firewall", "nat", "rpki"}},
	{"Services", []string{"dns", "dynamic-dns", "dhcp-relay"}},
	{"High availability", []string{"vrrp", "maintenance-mode"}},
	{"Quality of service", []string{"qos"}},
	{"Monitoring and troubleshooting", []string{"monitoring", "sflow", "bmp", "grafana", "system-health", "troubleshooting", "speed-test"}},
	{"Software", []string{"upgrade", "releases"}},
	{"Deployment", []string{"memory", "performance", "virtual-machines", "containers"}},
	{"Reference", []string{"api"}},
	{"Development", []string{"architecture", "maintenance"}},
}

// Pages returns the whole manual.
func Pages() []Page {
	entries, _ := files.ReadDir(".") // part of the program
	var out []Page
	for _, e := range entries {
		b, _ := files.ReadFile(e.Name())
		text := string(b)
		title, _, _ := strings.Cut(strings.TrimPrefix(text, "# "), "\n")
		out = append(out, Page{Name: strings.TrimSuffix(e.Name(), ".md"), Title: title, Text: text})
	}
	rank := map[string]int{}
	for _, g := range groups {
		for _, name := range g.pages {
			rank[name] = len(rank) - len(entries) // before all others
			i := slices.IndexFunc(out, func(p Page) bool { return p.Name == name })
			if i >= 0 {
				out[i].Group = g.title
			}
		}
	}
	slices.SortStableFunc(out, func(a, b Page) int { return rank[a.Name] - rank[b.Name] })
	return out
}
