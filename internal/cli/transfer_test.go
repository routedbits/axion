package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/api"
)

func TestRenameAndCopy(t *testing.T) {
	r := newRig(t)
	r.run("configure", "set policy-options prefix-list NETS prefix 10.0.0.0/8", "set routing-options router-id 1.1.1.1", "set routing-options autonomous-system 65000",
		"set policy-options policy-statement IN term a then accept", "set policy-options policy-statement IN term b then reject", "set policy-options policy-statement IN term c then reject",
		"set protocols bgp group UP type external", "set protocols bgp group UP peer-as 65001", "set protocols bgp group UP import IN",
		"set protocols bgp group UP neighbor 192.0.2.2 authentication-key s3cret", "set protocols bgp group DOWN type external", "set protocols bgp group DOWN peer-as 65002")
	r.run("commit")

	if out := r.run("rename policy-options policy-statement IN to policy-statement IMPORT"); out != "Changed as well:\n  protocols bgp group UP import\n" {
		t.Errorf("rename: %q", out)
	}
	r.contains(r.run("show | compare"), "IMPORT")
	r.run("edit policy-options policy-statement IMPORT")
	for _, c := range []string{"rename term b to term middle", "copy term a to term to", "rename term to to term a-2"} {
		if out := r.run(c); out != "" {
			t.Errorf("%s: %q", c, out)
		}
	}
	order := ""
	for _, l := range strings.Split(r.run("show"), "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "term" {
			order += f[1] + " "
		}
	}
	if order != "a a-2 middle c " {
		t.Errorf("order of the terms: %s", order)
	}
	r.run("top", "edit protocols bgp")
	r.run("copy group UP neighbor 192.0.2.2 to neighbor 192.0.2.3", "rename group UP neighbor 192.0.2.2 to group DOWN neighbor 192.0.2.4", "top")
	r.contains(r.run("show | display set"), "group UP neighbor 192.0.2.3 authentication-key", "group DOWN neighbor 192.0.2.4 authentication-key")
	r.contains(r.run("commit"), "commit complete")

	// Something is called "to" on the way.
	r.run("copy protocols bgp group UP to group to", "copy protocols bgp group UP neighbor 192.0.2.3 to protocols bgp group to neighbor 192.0.2.8")
	r.contains(r.run("show | display set"), "group to neighbor 192.0.2.8 authentication-key")
	words := func(line ...string) (out []string) {
		for _, c := range completeTransfer(r.Shell, t.Context(), line) {
			out = append(out, c.Word)
		}
		return out
	}
	for line, x := range map[string]struct{ has, lacks string }{
		"protocols bgp group":             {"UP", "to protocols"},
		"protocols bgp group UP":          {"to", "group"},
		"protocols bgp group UP to":       {"group", "UP"},
		"protocols bgp group UP to group": {"<name>", "DOWN"}, // it is taken
	} {
		if got := words(strings.Fields(line)...); !slices.Contains(got, x.has) || slices.Contains(got, x.lacks) {
			t.Errorf("behind %q: %q", line, got)
		}
	}
	// All of several operations, or none.
	if err := r.Client.Edit(t.Context(), api.Operation{Op: "rename", Path: []string{"protocols", "bgp", "group", "UP"}, To: []string{"protocols", "bgp", "group", "X"}},
		api.Operation{Op: "copy", Path: []string{"protocols", "bgp", "group", "NONE"}, To: []string{"protocols", "bgp", "group", "Y"}}); err == nil || strings.Contains(r.run("show"), "group X") {
		t.Errorf("half of it was done: %v", err)
	}

	before := r.run("show")
	for command, want := range map[string]string{
		"rename policy-options policy-statement NONE to policy-statement X": "not found",
		"copy protocols bgp group UP to group DOWN":                         "exists already",
		"copy protocols bgp group UP neighbor 192.0.2.3 to neighbor bogus":  "bogus",
		"copy system host-name to host-name":                                "usage",
		"rename policy-options policy-statement IMPORT":                     "usage",
	} {
		r.fails(command, want)
		if after := r.run("show"); after != before {
			t.Fatalf("%s changed something:\n%s", command, after)
		}
	}
}
