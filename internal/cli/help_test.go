package cli

import (
	"strings"
	"testing"

	"github.com/routedbits/axion/docs"
)

func TestHelp(t *testing.T) {
	r := newRig(t)
	for line, want := range map[string][]string{
		"help":                                   {"help bgp", "help search blackhole"},
		"help policy":                            {"ROUTING POLICY", "PARAMETERS AND VARIABLES", "    policy-options {"},
		"man bgp multihop":                       {"SESSION OPTIONS", "multihop 5"},
		"help show route":                        {"Show the routing table.", "| display json", "show route filtered", "neighbor <address>", "help bgp \"show route\""},
		"help show firewall rules":               {"Show the nftables rules in the kernel."},
		"help commit":                            {"Activate the changes."},
		"help configuration bfd":                 {"protocols bgp group bfd", "Enable BFD for fast failure detection.", "Also available at", "routing-instances protocols bgp group neighbor bfd"},
		"help prefix-limit-action":               {"<warn|block|restart|disable>", "Values: warn, block, restart, disable"},
		"help configuration system services ssh": {"Statements", "allow-passwords", "help management \"ssh\""},
		"help configuration protocols bgp group G neighbor 192.0.2.1 role": {"protocols bgp group neighbor role"},
		"help configuration system name-server 192.0.2.1":                  {"Accepts several values"},
		"help configuration system login user class":                       {"This statement is required."},
		"help search rpki invalid":                                         {"help rpki"},
		"help grafana":                                                     {"Picture: All routers", "AxionBgpSessionDown"},
		"help search xyzzy":                                                {"No results for"},
	} {
		r.contains(r.run(line), want...)
	}
	r.fails("help bogus", "no page, command, or statement")
	r.fails("help bgp xyzzy", "does not mention")
	r.fails("help search", "usage")
	r.run("configure")
	r.contains(r.run("help local-address"), "Source address of the session")
}

// TestManualFitsTheScreen formats all pages in colors and different widths.
func TestManualFitsTheScreen(t *testing.T) {
	for _, columns := range []int{80, 132} {
		c := newConsole()
		c.columns, c.lines = columns, 24
		var b strings.Builder
		s := &Shell{Out: &b, screen: &screen{c, nil}}
		for _, p := range docs.Pages() {
			b.Reset()
			s.markdown(p.Text)
			out := b.String()
			if strings.Contains(out, "](") || strings.Contains(out, "**") || strings.Contains(out, "|---") {
				t.Errorf("%s: Markdown is left", p.Name)
			}
			for l := range strings.Lines(out) {
				l = strings.TrimRight(l, "\n")
				if width(l) > columns && !strings.HasPrefix(l, "    ") { // examples stay as they are
					t.Errorf("%s: %d columns in %q", p.Name, width(l), l)
				}
				if strings.Count(l, "\x1b[0m") != strings.Count(l, "\x1b[")-strings.Count(l, "\x1b[0m") {
					t.Errorf("%s: colors leak from %q", p.Name, l)
				}
			}
		}
	}
}

func TestPager(t *testing.T) {
	c, leave := session(t)
	defer leave()
	c.press(t, "help policy\r")
	c.waitFor(t, "ROUTING POLICY")
	c.waitFor(t, "  q quit")
	if strings.Contains(c.text(), "FORWARDING TABLE POLICY") {
		t.Fatal("everything at once")
	}
	c.press(t, "G")
	c.waitFor(t, "FORWARDING TABLE POLICY")
	c.waitFor(t, "|  100%")
	c.press(t, "g \x1b[A\x1b[B\x1b[5~")
	c.press(t, "\x03") // like in every other display
	c.waitFor(t, "\x1b[?1049l")
	c.press(t, "help bgp\r")
	c.waitFor(t, "Dual-homed edge router")
	c.press(t, "q")
}
