package netif

import (
	"net/netip"
	"testing"
)

func TestConnected(t *testing.T) {
	p := func(l ...string) (out []netip.Prefix) {
		for _, s := range l {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	links := []Link{
		{Name: "eth0", Addresses: p("192.0.2.1/24", "fe80::1/64")}, {Name: "eth1", Addresses: p("192.0.2.129/25", "2001:db8::1/64", "fe80::2/64")},
		{Name: "eth2", Instance: "red", Addresses: p("192.0.2.1/24")},
	}
	for _, x := range [][3]string{
		{"", "192.0.2.5", "eth0"}, {"", "192.0.2.130", "eth1"}, {"red", "192.0.2.130", "eth2"}, {"", "2001:db8::5", "eth1"},
		{"", "fe80::5%eth1", "eth1"}, {"red", "fe80::5%eth1", ""}, {"", "198.51.100.1", ""}, {"", "192.0.2.0/24", ""},
	} {
		got := ""
		if l := Connected(links, x[0], x[1]); l != nil {
			got = l.Name
		}
		if got != x[2] {
			t.Errorf("%s %s: %q, want %q", x[0], x[1], got, x[2])
		}
	}
}
