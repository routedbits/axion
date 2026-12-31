package bird

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/test/rtr"
)

// TestRealOrigins asks a real BIRD what two caches told it.
func TestRealOrigins(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	a := rtr.Serve(t, 2, []rtr.Origin{{Prefix: "192.0.2.0/24", Max: 24, AS: 65001}, {Prefix: "192.0.2.0/24", Max: 25, AS: 65002}, {Prefix: "192.0.0.0/16", Max: 20, AS: 65003}, {Prefix: "10.0.0.0/8", Max: 8, AS: 0}, {Prefix: "2001:db8::/32", Max: 48, AS: 65001}})
	b := rtr.Serve(t, 2, []rtr.Origin{{Prefix: "192.0.2.0/24", Max: 24, AS: 65001}, {Prefix: "198.51.100.0/24", Max: 24, AS: 65001}})
	d := start(t, fmt.Sprintf(`router id 1.1.1.1; ipv4 table master4; ipv6 table master6; roa4 table rpki4; roa6 table rpki6; protocol device {}
protocol static { ipv4; route 0.0.0.0/0 blackhole; }
protocol rpki rpki_a { description "a"; vrf default; roa4 { table rpki4; }; roa6 { table rpki6; }; remote 127.0.0.1 port %d; }
protocol rpki rpki_b { description "b"; roa4 { table rpki4; }; roa6 { table rpki6; }; remote 127.0.0.1 port %d; }
protocol rpki rpki_c { description "c"; roa4 { table rpki4; }; remote 127.0.0.1 port 1; retry 5; }
protocol rpki rpki_e { description "e"; roa4 { table rpki4; }; remote 127.0.0.1 port 323; }
protocol rpki rpki_d { disabled; description "d"; roa4 { table rpki4; }; remote "x.example.net" port 1; }`, a.Port(), b.Port()))
	ctx := context.Background()
	state := map[string]*Connection{}
	for i := 0; i < 100; i++ {
		l, _ := d.Connections(ctx)
		for _, c := range l {
			state[c.Name] = c
		}
		if len(state) == 5 && state["a"].RPKI.IPv4 == 4 && state["a"].RPKI.IPv6 == 1 && state["b"].RPKI.IPv4 == 2 && state["c"].RPKI.Retry != nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(state) != 5 {
		t.Fatalf("connections %v", state)
	}
	x := state["a"].RPKI
	if !state["a"].Up || x.Address != "127.0.0.1" || x.Port != int(a.Port()) || x.Instance != "" || x.Session != "7" || x.Serial != "42" || x.Version == "" ||
		x.IPv4 != 4 || x.IPv6 != 1 || x.Updated == nil || x.Refresh == nil || x.RefreshInterval != 3600 || x.Expire == nil || x.ExpireInterval != 7200 || x.Retry != nil {
		t.Errorf("cache a: %+v", x)
	}
	if x := state["c"].RPKI; state["c"].Up || x.Retry == nil || x.RetryInterval != 5 || x.Session != "" || x.Updated != nil {
		t.Errorf("cache that does not answer: %+v", x)
	}
	if x := state["e"].RPKI; x.Port != 323 {
		t.Errorf("cache at the usual port: %+v", x)
	}
	if x := state["d"].RPKI; state["d"].Up || x.Address != "" {
		t.Errorf("cache without address: %+v", x)
	}

	// What the caches say about prefixes are no routes.
	if l, err := d.Routes(ctx, RouteQuery{}); err != nil || len(l.Routes) != 1 || l.Routes[0].Protocol != "static" {
		t.Errorf("routes: %+v, %v", l, err)
	}

	as := func(n uint32) *uint32 { return &n }
	for _, c := range []struct {
		q    OriginQuery
		want string
		more bool
	}{
		{OriginQuery{}, "10.0.0.0/8-8 AS0 [a], 192.0.0.0/16-20 AS65003 [a], 192.0.2.0/24-24 AS65001 [a b], 192.0.2.0/24-25 AS65002 [a], 198.51.100.0/24-24 AS65001 [b], 2001:db8::/32-48 AS65001 [a]", false},
		{OriginQuery{For: "192.0.2.0/24"}, "192.0.0.0/16-20 AS65003 [a], 192.0.2.0/24-24 AS65001 [a b], 192.0.2.0/24-25 AS65002 [a]", false},
		{OriginQuery{For: "192.0.0.0/20"}, "192.0.0.0/16-20 AS65003 [a]", false},
		{OriginQuery{For: "192.0.2.1", AS: as(65001)}, "192.0.2.0/24-24 AS65001 [a b]", false},
		{OriginQuery{For: "2001:db8:1::1"}, "2001:db8::/32-48 AS65001 [a]", false},
		{OriginQuery{AS: as(0)}, "10.0.0.0/8-8 AS0 [a]", false},
		{OriginQuery{Server: "b"}, "192.0.2.0/24-24 AS65001 [b], 198.51.100.0/24-24 AS65001 [b]", false},
		{OriginQuery{Server: "c"}, "", false},
		{OriginQuery{AS: as(65001), Server: "a", Limit: 1}, "192.0.2.0/24-24 AS65001 [a]", true},
	} {
		l, more, err := d.Origins(ctx, c.q)
		var got []string
		for _, o := range l {
			slices.Sort(o.Servers)
			got = append(got, fmt.Sprintf("%s-%d AS%d %v", o.Prefix, o.MaxLength, o.AS, o.Servers))
		}
		slices.Sort(got)
		if s := strings.Join(got, ", "); err != nil || s != c.want || more != c.more {
			t.Errorf("%+v: %s, more %v, %v", c.q, s, more, err)
		}
	}
	for _, q := range []OriginQuery{{For: "nonsense"}, {For: "fe80::1%eth0"}, {Server: "nobody"}} {
		if _, _, err := d.Origins(ctx, q); !errors.Is(err, ErrQuery) {
			t.Errorf("%+v: %v", q, err)
		}
	}

	created := state["a"].Since
	time.Sleep(1100 * time.Millisecond) // the age has a resolution of a second or better
	if err := d.ClearCache(ctx, "a"); err != nil {
		t.Error(err)
	}
	for i := 0; ; i++ {
		l, _ := d.Connections(ctx)
		if j := slices.IndexFunc(l, func(c *Connection) bool { return c.Name == "a" }); j >= 0 && l[j].Up && l[j].Since != created && l[j].RPKI.IPv4 == 4 {
			break
		}
		if i == 100 {
			t.Fatal("the connection did not come back")
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, name := range []string{"d", "nobody"} {
		if err := d.ClearCache(ctx, name); !errors.Is(err, ErrQuery) {
			t.Errorf("clear %s: %v", name, err)
		}
	}

	if err := d.Configure(ctx, "router id 1.1.1.1; protocol device {}"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if l, _ := d.Connections(ctx); len(l) == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if l, more, err := d.Origins(ctx, OriginQuery{}); err != nil || len(l) != 0 || more {
		t.Errorf("without servers: %v %v %v", l, more, err)
	}
}
