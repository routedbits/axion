package bird

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPathMasks(t *testing.T) {
	for in, want := range map[string]string{
		"174":               "* [174] *",
		"_174_":             "* [174] *",
		"^174":              "[174] *",
		"13335$":            "* [13335]",
		"^$":                "",
		"^.$":               "?",
		"^.+$":              "? +",
		"174 .* 13335$":     "* [174] * [13335]",
		"^174_.*_13335$":    "[174] * [13335]",
		"^174+ (1|2) .$":    "[174] + [1, 2] ?",
		"[64512-65534]":     "* [64512..65534] *",
		"^174 | [1,3-4] 5$": "[174] * or * [1, 3..4] [5]",
	} {
		if m, err := pathMasks(in); err != nil || strings.Join(m, " or ") != want {
			t.Errorf("%s: %q, %v, want %q", in, m, err, want)
		}
	}
	for _, in := range []string{"", "1||2", "174[0-9]", "17.*", "174*", "174?", ".?", "(1 2|3", "4294967296", "[5-1]", "[]", "[ ]", "1 =] ; x", "a", "^^1", "1$2", "(174 13335)", "(1 2|3)", "(|1)", "(1||2)", "()"} {
		if m, err := pathMasks(in); err == nil {
			t.Errorf("%q is accepted: %q", in, m)
		}
	}
}

func TestFilters(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	attrs := func(path, more string) string {
		out := "{ bgp_path = +empty+; "
		as := strings.Fields(path)
		slices.Reverse(as)
		for _, a := range as {
			out += "bgp_path.prepend(" + a + "); "
		}
		return out + more + " };\n"
	}
	table := func(a, b, c, d, e string) string {
		return "route " + a + " blackhole " + attrs("64500 174 13335", "bgp_community.add((174,100)); bgp_large_community.add((174,1,2));") +
			"route " + b + " blackhole " + attrs("64500 64500 13335", "bgp_ext_community.add((rt,65001,5));") +
			"route " + c + " blackhole " + attrs("174", "bgp_community.add((174,200));") +
			"route " + d + " blackhole " + attrs("", "") +
			"route " + e + " blackhole;\n" // not from BGP
	}
	conf := `router id 1.1.1.1; protocol device {} roa4 table rpki4; roa6 table rpki6; ipv4 table master4; ipv6 table master6; ` +
		`ipv4 table ` + TableName("Blue", true) + `; ` +
		`protocol static r4 { roa4 { table rpki4; }; route 10.1.0.0/16 max 16 as 13335; route 10.2.0.0/16 max 16 as 1; }
protocol static r6 { roa6 { table rpki6; }; route 2001:db8:1::/48 max 48 as 13335; route 2001:db8:2::/48 max 48 as 1; }
protocol static s4 { ipv4; ` + table("10.1.0.0/16", "10.2.0.0/16", "10.2.3.0/24", "10.4.0.0/16", "10.5.0.0/16") + `}
protocol static s6 { ipv6; ` + table("2001:db8:1::/48", "2001:db8:2::/48", "2001:db8:2:3::/64", "2001:db8:4::/48", "2001:db8:5::/48") + `}
protocol static blue { ipv4 { table ` + TableName("Blue", true) + `; }; ` + table("10.1.0.0/16", "10.2.0.0/16", "10.2.3.0/24", "10.4.0.0/16", "10.5.0.0/16") + `}
`
	d := start(t, conf)
	ctx := context.Background()
	for range 50 {
		// The RPKI tables are filled on their own, maybe after the routes. Only one route of
		// each family stays unknown.
		all, err := d.Routes(ctx, RouteQuery{Count: true})
		unknown, err2 := d.Routes(ctx, RouteQuery{Count: true, RPKI: "unknown"})
		if err == nil && err2 == nil && all.Total == 10 && unknown.Total == 2 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	names := map[string]string{"10.1.0.0/16": "a", "10.2.0.0/16": "b", "10.2.3.0/24": "c", "10.4.0.0/16": "d", "10.5.0.0/16": "e",
		"2001:db8:1::/48": "a", "2001:db8:2::/48": "b", "2001:db8:2:3::/64": "c", "2001:db8:4::/48": "d", "2001:db8:5::/48": "e"}
	for q, want := range map[RouteQuery]string{
		{}:                                      "abcde",
		{Protocol: BGP}:                         "abcd",
		{OriginAS: "13335"}:                     "ab",
		{ThroughAS: "174"}:                      "ac",
		{NeighborAS: "174"}:                     "c",
		{NeighborAS: "64500", ThroughAS: "174"}: "a",
		{ASPath: "174 13335$"}:                  "a",
		{ASPath: "^64500+ 13335$"}:              "b",
		{ASPath: "^174$|^$"}:                    "cd",
		{ASPath: "^. ."}:                        "ab",
		{PathLength: "0-1"}:                     "cd",
		{PathLength: "3"}:                       "ab",
		{Community: "174:*"}:                    "ac",
		{Community: "174:200"}:                  "c",
		{Community: "174:1:*"}:                  "a",
		{Community: "rt:65001:5"}:               "b",
		{Community: "no-export"}:                "",
		{RPKI: "valid"}:                         "a",
		{RPKI: "invalid"}:                       "bc",
		{RPKI: "unknown"}:                       "d",
		{RPKI: "invalid", OriginAS: "13335"}:    "b",
		{OriginAS: "13335", Active: true}:       "ab",
	} {
		for _, x := range []struct{ family, instance, inside string }{{Inet, "", "10.2.0.0/15"}, {Inet6, "", "2001:db8:2::/47"}, {Inet, "Blue", "10.2.0.0/15"}} {
			q.Family, q.Instance = x.family, x.instance
			get := func(q RouteQuery) (string, Page) {
				p, err := d.Routes(ctx, q)
				if err != nil {
					t.Errorf("%+v: %v", q, err)
				}
				got := ""
				for _, r := range p.Routes {
					got += names[r.Prefix]
				}
				return got, p
			}
			if got, p := get(q); got != want || p.Total != len(want) || p.Truncated {
				t.Errorf("%+v: %s, %d, want %s", q, got, p.Total, want)
			}
			c := q
			c.Count = true
			if got, p := get(c); got != "" || p.Total != len(want) {
				t.Errorf("%+v: %s, %d", c, got, p.Total)
			}
			q.For, q.OrLonger = x.inside, true
			want := strings.Map(func(r rune) rune { return map[bool]rune{true: r, false: -1}[r == 'b' || r == 'c'] }, want)
			if got, p := get(q); got != want || p.Total != len(want) {
				t.Errorf("%+v: %s, %d, want %s", q, got, p.Total, want)
			}
			q.For, q.OrLonger = "", false
		}
	}
	if p, err := d.Routes(ctx, RouteQuery{For: "10.2.3.4", OriginAS: "13335"}); err != nil || len(p.Routes) != 0 {
		t.Errorf("%v, %v", p.Routes, err)
	}
	// The longest filters fit into a command.
	long := RouteQuery{Neighbor: "2001:db8:1111:2222:3333:4444:5555:6666", Instance: strings.Repeat("i", 15), OriginAS: "13335", session: "s4", Table: "master4", Family: Inet}
	for long.ASPath = "1"; ; long.ASPath += "|65000" {
		if _, err := d.Routes(ctx, long); errors.Is(err, ErrQuery) {
			break
		} else if err != nil {
			t.Fatalf("%d bytes: %v", len(long.ASPath), err)
		}
	}
	// Pages end with the prefix.
	for after, want := range map[string]string{"": "10.2.0.0/16", "10.2.0.0/16": "10.2.3.0/24", "10.2.3.0/24": "", "10.3.0.0/16": ""} {
		p, err := d.Routes(ctx, RouteQuery{For: "10.2.0.0/16", OrLonger: true, Limit: 1, After: after})
		got := ""
		for _, r := range p.Routes {
			got = r.Prefix
		}
		if err != nil || got != want || p.Total != 2 {
			t.Errorf("after %q: %v, %v, want %s", after, got, err, want)
		}
	}
	for _, q := range []RouteQuery{{OriginAS: "1; x"}, {OriginAS: "0"}, {NeighborAS: "x"}, {ThroughAS: "-1"}, {PathLength: "5-1"}, {PathLength: "x"}, {Community: "1:2) x"}, {RPKI: "good"}, {ASPath: strings.Repeat("1 ", 300)}, {Protocol: "x"}, {ASPath: "=]"}, {OrLonger: true}, {For: "10.0.0.1", OrLonger: true}} {
		if _, err := d.Routes(ctx, q); !errors.Is(err, ErrQuery) {
			t.Errorf("%+v: %v", q, err)
		}
	}
	d = start(t, "router id 1.1.1.1; protocol device {} ipv4 table master4; ipv6 table master6;")
	for range 50 {
		if _, err := d.Routes(ctx, RouteQuery{}); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err := d.Routes(ctx, RouteQuery{RPKI: "valid"}); !errors.Is(err, ErrQuery) {
		t.Errorf("without RPKI: %v", err)
	}
}
