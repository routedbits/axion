package bird

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"testing"
	"time"
)

// TestBelowFiltered: a prefix whose routes are all rejected does not hide the route that
// packets take.
func TestBelowFiltered(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	// More than one would like to pass one by one.
	chain4, chain6 := "", ""
	for i := 9; i <= 32; i++ {
		chain4 += fmt.Sprintf("route %s blackhole; ", netip.PrefixFrom(netip.MustParseAddr("10.128.0.1"), i).Masked())
	}
	for i := 33; i <= 128; i++ {
		chain6 += fmt.Sprintf("route %s blackhole; ", netip.PrefixFrom(netip.MustParseAddr("2001:db8:8000::1"), i).Masked())
	}
	tables := func(suffix, four, six string) string {
		return `protocol static a4` + suffix + ` { ipv4 { table ` + four + `; }; route 10.0.0.0/8 blackhole; route 10.2.9.0/28 blackhole; route 10.4.0.0/16 blackhole { bgp_path = +empty+; bgp_path.prepend(174); }; }
protocol static r4` + suffix + ` { ipv4 { table ` + four + `; import keep filtered on; import filter { reject; }; }; route 10.2.0.0/16 blackhole; route 10.2.9.0/24 blackhole; route 10.4.0.0/16 blackhole; route 11.0.0.0/8 blackhole; ` + chain4 + `}
protocol static a6` + suffix + ` { ipv6 { table ` + six + `; }; route 2001:db8::/32 blackhole; route 2001:db8:2:9:8000::/65 blackhole; }
protocol static r6` + suffix + ` { ipv6 { table ` + six + `; import keep filtered on; import filter { reject; }; }; route 2001:db8:2::/48 blackhole; route 2001:db8:2:9::/64 blackhole; route ::/0 blackhole; ` + chain6 + `}
`
	}
	d := start(t, `router id 1.1.1.1; protocol device {} ipv4 table master4; ipv6 table master6; ipv4 table `+TableName("Blue", true)+`; ipv6 table `+TableName("Blue", false)+`;
`+tables("", "master4", "master6")+tables("b", TableName("Blue", true), TableName("Blue", false)))
	ctx := context.Background()
	for range 50 {
		p, err := d.Routes(ctx, RouteQuery{Count: true, Instance: "Blue"})
		q, err2 := d.Routes(ctx, RouteQuery{Count: true, View: Filtered, Instance: "Blue"})
		if err == nil && err2 == nil && p.Total == 5 && q.Total == 7+24+96 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, instance := range []string{"", "Blue"} {
		for _, x := range []struct {
			q    RouteQuery
			want string
		}{
			{RouteQuery{For: "10.2.8.1"}, "10.0.0.0/8"},
			{RouteQuery{For: "10.2.9.200"}, "10.0.0.0/8"}, // two of them on the way
			{RouteQuery{For: "10.2.9.1"}, "10.2.9.0/28"},
			{RouteQuery{For: "10.9.9.9"}, "10.0.0.0/8"},
			{RouteQuery{For: "10.128.0.1"}, "10.0.0.0/8"},
			{RouteQuery{For: "2001:db8:8000::1"}, "2001:db8::/32"},
			{RouteQuery{For: "11.1.1.1"}, ""}, // rejected, and nothing else
			{RouteQuery{For: "12.1.1.1"}, ""},
			{RouteQuery{For: "2001:db8:2:8::1"}, "2001:db8::/32"},
			{RouteQuery{For: "2001:db8:2:9::1"}, "2001:db8::/32"},
			{RouteQuery{For: "2001:db8:2:9:8000::1"}, "2001:db8:2:9:8000::/65"},
			{RouteQuery{For: "2001:db9::1"}, ""}, // below a rejected default route
			{RouteQuery{For: "10.2.8.1", View: Filtered}, "10.2.0.0/16"},
			{RouteQuery{For: "10.2.0.0/16"}, ""}, // exactly this one
			{RouteQuery{For: "10.4.0.1", OriginAS: "174"}, "10.4.0.0/16"},
			{RouteQuery{For: "10.4.0.1", OriginAS: "175"}, ""}, // the best match is another one
			{RouteQuery{For: "10.4.0.1", Active: true}, "10.4.0.0/16"},
		} {
			x.q.Instance = instance
			p, err := d.Routes(ctx, x.q)
			got := ""
			for _, r := range p.Routes {
				got += r.Prefix
			}
			if err != nil || got != x.want || p.Total != len(p.Routes) {
				t.Errorf("%+v: %q, %d, %v, want %q", x.q, got, p.Total, err, x.want)
			}
			x.q.Count = true
			if p, err := d.Routes(ctx, x.q); err != nil || (p.Total == 1) != (x.want != "") {
				t.Errorf("%+v: %d, %v", x.q, p.Total, err)
			}
		}
	}
}
