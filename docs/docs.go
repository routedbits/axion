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
	Text  string
}

// order is that of reading. Pages that are missing here come last.
var order = []string{
	"getting-started", "command-line", "configuration-management", "tasks", "examples",
	"management", "certificates", "backup",
	"interfaces", "addresses", "bridges", "tunnels",
	"static", "bgp", "policy", "routes", "vrf",
	"firewall", "nat", "rpki",
	"dns", "dynamic-dns", "dhcp-relay",
	"vrrp", "maintenance-mode",
	"qos",
	"monitoring", "sflow", "bmp", "grafana", "system-health", "troubleshooting", "speed-test",
	"upgrade", "releases",
	"memory", "virtual-machines", "containers", "containerlab",
	"api",
	"architecture", "maintenance",
}

// Pages returns the whole manual.
func Pages() []Page {
	entries, _ := files.ReadDir(".") // part of the program
	var out []Page
	for _, e := range entries {
		b, _ := files.ReadFile(e.Name())
		text := string(b)
		title, _, _ := strings.Cut(strings.TrimPrefix(text, "# "), "\n")
		out = append(out, Page{strings.TrimSuffix(e.Name(), ".md"), title, text})
	}
	rank := func(p Page) int {
		if i := slices.Index(order, p.Name); i >= 0 {
			return i
		}
		return len(order)
	}
	slices.SortStableFunc(out, func(a, b Page) int { return rank(a) - rank(b) })
	return out
}
