package bird

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestInactiveReason: why BIRD prefers the routes of one neighbor, for each property.
func TestInactiveReason(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	long := strings.Repeat("bgp_path.prepend(4200000002); ", 90) // BIRD does not write all of it
	d := start(t, `router id 1.1.1.1; ipv4 table master4; roa4 table rpki4; roa6 table rpki6; protocol device {}
protocol static hops { ipv4; route 172.20.0.0/16 via "lo"; }
protocol static roas { roa4 { table rpki4; }; route 10.1.0.0/16 max 16 as 65002; route 10.10.0.0/16 max 16 as 65002; route 10.2.0.0/16 max 16 as 1; }
filter second {
  if net = 10.1.0.0/16 then preference = 90;
  if net = 10.2.0.0/16 then bgp_local_pref = 50;
  if net = 10.7.0.0/16 then bgp_community.add((65535, 6));
  if net = 10.12.0.0/16 then { `+strings.Repeat("bgp_community.add((65002, 10000 + bgp_community.len)); ", 60)+` bgp_community.add((65535, 6)); }
  if net ~ [10.10.0.0/16, 10.11.0.0/16] then { `+long+` }
  if net = 10.11.0.0/16 then bgp_path.prepend(4200000002);
  accept;
}
template bgp n { local 127.0.0.1 port 17911 as 65001; multihop; passive; ipv4 { import all; export none; }; }
filter first { if net = 10.11.0.0/16 then { `+long+` } accept; }
protocol bgp a from n { neighbor 127.0.0.2 as 65002; ipv4 { import filter first; }; }
protocol bgp b from n { neighbor 127.0.0.3 as 65002; ipv4 { import filter second; }; }
protocol bgp c from n { neighbor 127.0.0.4 as 65001; }
`)
	start(t, `router id 2.2.2.2; ipv4 table master4; protocol device {}
protocol static { ipv4; route 10.1.0.0/16 blackhole; route 10.2.0.0/16 blackhole; route 10.3.0.0/16 blackhole; route 10.4.0.0/16 blackhole;
  route 10.5.0.0/16 blackhole; route 10.6.0.0/16 blackhole; route 10.7.0.0/16 blackhole; route 10.8.0.0/16 blackhole; route 10.9.0.0/16 blackhole;
  route 10.10.0.0/16 blackhole; route 10.11.0.0/16 blackhole; route 10.12.0.0/16 blackhole; }
filter second {
  if net = 10.3.0.0/16 then bgp_path.prepend(65002);
  if net = 10.4.0.0/16 then bgp_origin = ORIGIN_INCOMPLETE;
  if net = 10.5.0.0/16 then bgp_med = 10;
  if net ~ [10.6.0.0/16, 10.8.0.0/16] then reject;
  bgp_next_hop = 172.20.0.1;
  accept;
}
filter inside { if net !~ [10.6.0.0/16, 10.8.0.0/16] then reject; bgp_path.prepend(65002); bgp_next_hop = 172.20.0.1; if net = 10.8.0.0/16 then bgp_next_hop = 203.0.113.9; accept; }
template bgp n { neighbor 127.0.0.1 port 17911; multihop; connect delay time 1; connect retry time 1; error wait time 1, 1; ipv4 { import none; export filter { bgp_next_hop = 172.20.0.1; accept; }; }; }
protocol bgp a from n { router id 2.2.2.2; local 127.0.0.2 port 17912 as 65002; neighbor as 65001; }
protocol bgp b from n { router id 3.3.3.3; local 127.0.0.3 port 17912 as 65002; neighbor as 65001; ipv4 { export filter second; }; }
protocol bgp c from n { router id 1.1.1.2; local 127.0.0.4 port 17912 as 65001; neighbor as 65001; ipv4 { export filter inside; }; }
`)
	wants := map[string][2]string{ // reason, RPKI state
		"10.1.0.0/16": {ByPreference, "valid"}, "10.2.0.0/16": {ByLocalPreference, "invalid"}, "10.3.0.0/16": {ByPathLength, "unknown"},
		"10.4.0.0/16": {ByOrigin, "unknown"}, "10.5.0.0/16": {ByMED, "unknown"}, "10.6.0.0/16": {ByExternal, "unknown"},
		"10.7.0.0/16": {ByStale, "unknown"}, "10.8.0.0/16": {ByNextHop, "unknown"}, "10.9.0.0/16": {ByRouterID, "unknown"},
		"10.10.0.0/16": {ByPathLength, "valid"}, "10.11.0.0/16": {"", "unknown"}, "10.12.0.0/16": {ByStale, "unknown"},
	}
	for range 200 {
		if p, err := d.Routes(t.Context(), RouteQuery{Count: true, Protocol: BGP}); err == nil && p.Total == 2*len(wants) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	check := func(r []*Route, reason string) {
		t.Helper()
		if len(r) != 2 || !r[0].Active || r[1].Active || r[0].Communities != "" || r[0].From != "127.0.0.2" || r[0].InactiveReason != "" || r[1].InactiveReason != reason {
			t.Errorf("want %s:", reason)
			for _, x := range r {
				t.Errorf("  %+v", *x)
			}
		}
	}
	for prefix, want := range wants {
		p, err := d.Routes(t.Context(), RouteQuery{For: prefix})
		if err != nil {
			t.Fatal(err)
		}
		check(p.Routes, want[0])
		for _, r := range p.Routes {
			if r.RPKI != want[1] {
				t.Errorf("%s: RPKI %q, want %q", prefix, r.RPKI, want[1])
			}
		}
	}
	p, err := d.Routes(t.Context(), RouteQuery{For: "10.0.0.0/8", OrLonger: true})
	if err != nil || len(p.Routes) != 2*len(wants) {
		t.Fatalf("%+v, %v", p, err)
	}
	for ; len(p.Routes) > 0; p.Routes = p.Routes[2:] {
		want := wants[p.Routes[0].Prefix]
		check(p.Routes[:2], want[0])
		if p.Routes[0].RPKI != want[1] || p.Routes[1].RPKI != want[1] {
			t.Errorf("%s in a list: RPKI %q and %q, want %q", p.Routes[0].Prefix, p.Routes[0].RPKI, p.Routes[1].RPKI, want[1])
		}
	}
	// With only some of the routes, the active one may be missing.
	if p, err = d.Routes(t.Context(), RouteQuery{For: "10.1.0.0/16", Neighbor: "127.0.0.3"}); err != nil && !errors.Is(err, ErrQuery) {
		t.Fatal(err)
	}
	for _, r := range p.Routes {
		if r.InactiveReason != "" {
			t.Errorf("from one neighbor: %+v", *r)
		}
	}
}

// TestCompare has what is hard to get from real neighbors.
func TestCompare(t *testing.T) {
	route := func(change func(*Route)) *Route {
		r := &Route{Protocol: fromBGP, Type: "unicast", Preference: 100, ASPath: "65002 65003", Origin: "IGP"}
		change(r)
		return r
	}
	a := &Session{Neighbor: "fe80::1%eth0", Kind: "external AS4", PeerID: "10.0.0.9"}
	b := &Session{Neighbor: "fe80::2%eth1", Kind: "external AS4", PeerID: "10.0.0.9"}
	for what, tt := range map[string]struct {
		active, other func(*Route)
		want          string
	}{
		"AIGP":                           {func(r *Route) { r.AIGP, r.metric = "10", "20" }, func(r *Route) { r.AIGP, r.metric = "5", "30" }, ByAIGP},
		"AIGP of one":                    {func(r *Route) { r.AIGP, r.metric = "10", "20" }, func(r *Route) { r.metric = "1" }, ByAIGP},
		"a set counts as one":            {func(r *Route) { r.ASPath = "1 {2 3 4}" }, func(r *Route) { r.ASPath = "1 2 3" }, ByPathLength},
		"a confederation does not count": {func(r *Route) { r.ASPath = "(64512 64513) 1 2" }, func(r *Route) { r.ASPath = "1 2 3" }, ByPathLength},
		"MED of different neighbors":     {func(r *Route) { r.MED = "50" }, func(r *Route) { r.ASPath = "65004 65003" }, ByAddress},
		"MED of our own routes":          {func(r *Route) { r.ASPath = "" }, func(r *Route) { r.ASPath, r.MED = "", "5" }, ""},
		"MED the wrong way round":        {func(r *Route) { r.MED = "50" }, func(*Route) {}, ""},
		"metric to the next hop":         {func(r *Route) { r.IGPMetric = "9" }, func(r *Route) { r.IGPMetric = "10" }, ByIGPMetric},
		"originator":                     {func(r *Route) { r.OriginatorID = "9.0.0.10" }, func(*Route) {}, ByRouterID},
		"cluster list":                   {func(r *Route) { r.ClusterList = "1.1.1.1" }, func(r *Route) { r.ClusterList = "1.1.1.1 2.2.2.2" }, ByClusterList},
		"address":                        {func(*Route) {}, func(*Route) {}, ByAddress},
		"not BGP":                        {func(r *Route) { r.Protocol = "static" }, func(*Route) {}, ""},
	} {
		active, other := route(tt.active), route(tt.other)
		got, undecided := compare(active, other)
		if undecided {
			got = compareNeighbors(active, other, a, b)
		}
		if got != tt.want {
			t.Errorf("%s: %q, want %q", what, got, tt.want)
		}
	}
	if got := compareNeighbors(route(func(*Route) {}), route(func(*Route) {}), a, &Session{Neighbor: "fe80::2%eth1"}); got != "" {
		t.Errorf("a session that is down: %q", got)
	}
}

func TestPathLine(t *testing.T) {
	for header, want := range map[string][4]string{ // preference, stale, metric, origin
		"* (200)": {"200", "", "", ""}, "* (100) [AS65002i]": {"100", "", "", "65002"}, "(100) [i]": {"100", "", "", ""}, "(100/?) [AS1e]": {"100", "", "?", "1"},
		"(100s/20) [AS65002?]": {"100", "s", "20", "65002"}, "(100-s/-) [AS65002i]": {"100", "s", "-", "65002"}, "(100) []": {"100", "", "", ""}, "! (100/5) [AS7i]": {"100", "", "5", "7"},
	} {
		for _, before := range []string{"10.0.0.0/8           unicast [bgp_a 2027-01-01T10:00:00Z from 192.0.2.1] ", "                     unreachable [x 10:21:39.467] "} {
			m := pathLine.FindStringSubmatch(before + header)
			if m == nil || [4]string(m[7:11]) != want {
				t.Errorf("%s: %q", header, m)
			}
		}
	}
}
