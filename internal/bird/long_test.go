package bird

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestLongAttributes: BIRD gives up on a line if an AS path has just the wrong length, cuts
// longer ones, and needs several lines for many communities. A neighbor chooses all of it, and
// must not be able to hide the routes of others.
func TestLongAttributes(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	d := start(t, `router id 1.1.1.1; ipv4 table master4; ipv6 table master6; protocol device {}
protocol bgp a { local 127.0.0.1 port 17921 as 65001; neighbor 127.0.0.2 as 65002; multihop; passive; ipv4 { import all; export none; }; }`)
	// 65002 is added when the route is sent. Four times 65003 and 94 times 6500 make 499 characters.
	path := func(n int, as string) string { return strings.Repeat("bgp_path.prepend("+as+"); ", n) }
	communities := ""
	for i := range 100 {
		communities += fmt.Sprintf("bgp_community.add((65002, %d)); bgp_ext_community.add((rt, 65002, %d)); bgp_large_community.add((65002, 1, %d)); ", 10000+i, 10000+i, 10000+i)
	}
	start(t, `router id 2.2.2.2; ipv4 table master4; ipv6 table master6; protocol device {}
protocol static { ipv4; route 10.1.0.0/16 blackhole; route 10.2.0.0/16 blackhole; route 10.3.0.0/16 blackhole; route 10.4.0.0/16 blackhole; }
filter out {
  if net = 10.2.0.0/16 then { `+path(4, "65003")+path(94, "6500")+` }
  if net = 10.3.0.0/16 then { `+path(200, "65003")+` }
  if net = 10.4.0.0/16 then { `+communities+` }
  accept;
}
protocol bgp b { local 127.0.0.2 port 17922 as 65002; neighbor 127.0.0.1 port 17921 as 65001; multihop; connect delay time 1; connect retry time 1; error wait time 1, 1; ipv4 { import none; export filter out; }; }`)
	for range 150 {
		if p, err := d.Routes(t.Context(), RouteQuery{Count: true}); err == nil && p.Total == 4 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	p, err := d.Routes(t.Context(), RouteQuery{})
	if err != nil || len(p.Routes) != 4 {
		t.Fatalf("%d routes, %v", len(p.Routes), err)
	}
	if got := p.Routes[0].ASPath; got != "65002" {
		t.Errorf("a route beside: %q", got)
	}
	if got := p.Routes[1]; got.ASPath != Cut || got.Origin != "IGP" || got.LocalPref != "100" {
		t.Errorf("the wrong length: %+v", got)
	}
	if got := p.Routes[2].ASPath; !strings.HasPrefix(got, "65002 65003 65003 ") || !strings.HasSuffix(got, Cut) {
		t.Errorf("longer: %q", got)
	}
	r := p.Routes[3]
	if n, e := len(strings.Fields(r.Communities)), len(strings.Fields(r.ExtendedCommunities)); n != 200 || e != 100 || len(r.Other) > 0 {
		t.Errorf("%d communities, %d extended, other %q", n, e, r.Other)
	}
}
