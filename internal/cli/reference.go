package cli

import (
	"fmt"
	"strings"
)

// Cell makes text safe for a cell of a Markdown table: placeholders such as
// <name> would be taken for HTML and disappear.
func Cell(s string) string { return strings.NewReplacer("|", `\|`, "<", `\<`).Replace(s) }

// Reference lists all commands as Markdown.
func Reference() string {
	var b strings.Builder
	var walk func(prefix string, cmds []*command)
	walk = func(prefix string, cmds []*command) {
		for _, c := range cmds {
			if c.run != nil {
				data := ""
				if c.data {
					data = "yes"
				}
				fmt.Fprintf(&b, "| `%s` | %s | %s |\n", prefix+c.name, Cell(c.help), data)
			}
			walk(prefix+c.name+" ", c.sub)
		}
	}
	for _, x := range []struct {
		title string
		cmds  []*command
	}{{"Operational mode", operationalCommands}, {"Configuration mode", configCommands}} {
		fmt.Fprintf(&b, "\n## %s\n\n| Command | Purpose | JSON |\n|---|---|---|\n", x.title)
		walk("", x.cmds)
	}
	b.WriteString("\n## Options\n\n| Command | Option | Purpose |\n|---|---|---|\n")
	for _, x := range []struct {
		command string
		options options
	}{
		{"show bgp, show bgp summary", bgpOptions},
		{"show bgp neighbor", neighborOptions},
		{"show bgp neighbor <address> routes, received-routes, advertised-routes", neighborRouteOptions},
		{"show route bgp", bgpFilters},
		{"show route, show route bgp, show route received, show route filtered, show route advertised", routeOptions},
		{"show log, monitor log", logOptions},
		{"monitor traffic", trafficOptions},
		{"ping", pingOptions},
		{"traceroute", traceOptions},
		{"mtr", mtrOptions},
		{"clear bgp neighbor", clearOptions},
		{"request maintenance start", startOptions},
		{"request maintenance close-sessions, request maintenance stop", maintenanceOptions},
		{"request speed-test", speedOptions},
		{"request system reboot", rebootOptions},
		{"request system software add", softwareOptions},
		{"load merge <url>, load replace <url>, load set <url>", loadOptions},
	} {
		for _, o := range x.options {
			fmt.Fprintf(&b, "| `%s` | `%s` | %s |\n", x.command, strings.TrimSpace(o.name+" "+o.value), Cell(o.help))
		}
	}
	return b.String()
}
