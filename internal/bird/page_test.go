package bird

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestHalves(t *testing.T) {
	for p, want := range map[string]string{
		"0.0.0.0/0": "0.0.0.0/1 128.0.0.0/1 255.255.255.255", "10.0.0.0/8": "10.0.0.0/9 10.128.0.0/9 10.255.255.255",
		"192.0.2.0/31": "192.0.2.0/32 192.0.2.1/32 192.0.2.1", "2001:db8::/32": "2001:db8::/33 2001:db8:8000::/33 2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
	} {
		p := netip.MustParsePrefix(p)
		low, high := halves(p)
		if got := fmt.Sprintf("%s %s %s", low, high, last(p)); got != want {
			t.Errorf("%s: %s, want %s", p, got, want)
		}
	}
}

// TestPages reads tables with more routes than are read at once, page by page.
func TestPages(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	var conf [2]strings.Builder
	var want []netip.Prefix
	add := func(p netip.Prefix) {
		v := &conf[1]
		if p.Addr().Is4() {
			v = &conf[0]
		}
		fmt.Fprintf(v, "route %s blackhole;\n", p)
		want = append(want, p)
	}
	for i := range 6000 { // close together, so that they have to be divided often
		i = i * 4001 % 6000 // BIRD must not have them in their order
		add(netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), 32))
		add(netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 0, byte(i >> 8), byte(i)}), 64))
	}
	for _, p := range []string{"0.0.0.0/0", "10.0.0.0/8", "10.1.0.0/16", "10.1.0.0/24", "10.1.0.0/31", "223.255.255.255/32", "::/0", "2001:db8::/32", "2001:db8::/48", "fd00::/8"} {
		add(netip.MustParsePrefix(p))
	}
	slices.SortFunc(want, func(a, b netip.Prefix) int {
		if a.Addr().Is4() != b.Addr().Is4() {
			return map[bool]int{true: -1, false: 1}[a.Addr().Is4()]
		}
		return comparePrefixes(a, b)
	})
	d := start(t, `router id 1.1.1.1; protocol device {} ipv4 table master4; ipv6 table master6; ipv6 table small;
protocol static mapped { ipv6 { table small; }; route ::ffff:10.0.1.0/120 blackhole; }
protocol static s4 { ipv4; `+conf[0].String()+`} protocol static s6 { ipv6; `+conf[1].String()+`}
protocol static again { ipv4 { preference 10; }; route 10.1.0.0/16 unreachable; route 10.1.0.5/32 unreachable; route 223.255.255.255/32 unreachable; }`)
	const twice = 3 // prefixes with two paths
	ctx := context.Background()
	for range 100 {
		if p, err := d.Routes(ctx, RouteQuery{Limit: 1}); err == nil && p.Total == len(want)+twice {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	v4 := twice + slices.IndexFunc(want, func(p netip.Prefix) bool { return p.Addr().Is6() })
	for _, limit := range []int{1000, 2500, 7000, v4 - 1, v4, 0} { // the last IPv4 prefix has two paths, one too many for v4-1
		q := RouteQuery{Limit: limit}
		var got []netip.Prefix
		paths := 0
		for range 20 {
			p, err := d.Routes(ctx, q)
			if err != nil {
				t.Fatal(err)
			}
			if p.Total != len(want)+twice || limit > 0 && len(p.Routes) > limit {
				t.Fatalf("limit %d: %d routes of %d, want %d", limit, len(p.Routes), p.Total, len(want)+twice)
			}
			paths += len(p.Routes)
			for i, r := range p.Routes {
				if i > 0 && r.Prefix == p.Routes[i-1].Prefix {
					if r.Active {
						t.Errorf("%s: the best path is not the first", r.Prefix)
					}
					continue
				}
				got = append(got, netip.MustParsePrefix(r.Prefix))
			}
			if !p.Truncated {
				break
			}
			q.After = p.Routes[len(p.Routes)-1].Prefix
		}
		if !slices.Equal(got, want) || paths != len(want)+twice {
			t.Errorf("limit %d: %d prefixes with %d paths, or not in order", limit, len(got), paths)
		}
	}
	for q, want := range map[RouteQuery]string{
		{Limit: 1, After: "10.0.0.0/8"}:                  "10.1.0.0/16 10.1.0.0/16", // both paths, or the next page would miss one
		{Limit: 1, After: "10.1.23.111/32"}:              "223.255.255.255/32 223.255.255.255/32",
		{Limit: 1, After: "223.255.255.255/32"}:          "::/0",
		{Limit: 1, After: "2001:db8:17:6f00::/64"}:       "fd00::/8",
		{Limit: 1, After: "fd00::/8"}:                    "",
		{Limit: 1, After: "10.1.0.0/16", Active: true}:   "10.1.0.0/24",
		{Limit: 2, After: "10.1.0.4/32", Family: "inet"}: "10.1.0.5/32 10.1.0.5/32",
	} {
		p, err := d.Routes(ctx, q)
		var got []string
		for _, r := range p.Routes {
			got = append(got, r.Prefix)
		}
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("%+v: %v, %v, want %s", q, got, err, want)
		}
	}
	if p, err := d.Routes(ctx, RouteQuery{Table: "small", Family: Inet6}); err != nil || p.Total != 1 || len(p.Routes) != 1 {
		t.Errorf("IPv4 in IPv6: %+v, %v", p, err)
	}
	if _, err := d.Routes(ctx, RouteQuery{After: "fd00::/8", Family: Inet}); !errors.Is(err, ErrQuery) {
		t.Errorf("after a prefix of the other family: %v", err)
	}
}
