package api

import (
	"net/netip"
	"testing"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/netif"
)

func TestLastResorts(t *testing.T) {
	l := []netif.DefaultRoute{
		{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("172.17.0.1"), Interface: "eth0"},
		{Prefix: netip.MustParsePrefix("::/0"), Interface: "eth0"},
	}
	for _, tt := range []struct {
		query string
		found bool
		want  string
	}{
		{"", true, "172.17.0.1 on eth0,dev eth0,"},
		{"1.1.1.1", false, "172.17.0.1 on eth0,"},
		{"1.1.1.1", true, ""}, // there is a better route
		{"2001:db8::1", false, "dev eth0,"},
		{"0.0.0.0/0", false, "172.17.0.1 on eth0,"},
		{"10.0.0.0/8", false, ""},
	} {
		got := ""
		for _, r := range lastResorts(l, tt.query, "", tt.found) {
			got += r.NextHops[0] + ","
		}
		if got != tt.want {
			t.Errorf("%q, found %v: %q, want %q", tt.query, tt.found, got, tt.want)
		}
	}
	if r := lastResorts(l, "", bird.Inet6, false); len(r) != 1 || r[0].NextHops[0] != "dev eth0" {
		t.Errorf("only IPv6: %+v", r)
	}
}
