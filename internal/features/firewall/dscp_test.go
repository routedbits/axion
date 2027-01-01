package firewall

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/testutil"
)

// TestMarks sends packets through the rules and looks at their class in the queue.
func TestMarks(t *testing.T) {
	testutil.RequireNamespace(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := netif.Kernel{}
	check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth28"}, PeerName: "eth29"}))
	t.Cleanup(func() { _ = k.Delete("eth28") })
	check(k.SetUp("eth29", true))
	check(k.SetUp("eth28", true))
	check(k.SetShaping("eth28", 1e9))
	check(k.AddAddress("eth28", netip.MustParsePrefix("10.9.28.1/24")))
	check(k.AddAddress("eth28", netip.MustParsePrefix("2001:db8:28::1/64")))
	to := map[string]string{"4": "10.9.28.2", "6": "2001:db8:28::2"}
	for _, a := range to {
		check(netlink.NeighAdd(&netlink.Neigh{LinkIndex: must1(netlink.LinkByName("eth28")).Attrs().Index, State: netlink.NUD_PERMANENT, IP: net.ParseIP(a), HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 2}}))
	}
	f := New(nft.Exec)
	check(f.Apply(t.Context(), parse(t, `firewall { output OUT; filter OUT { default-action accept;
  term limited { from { protocol udp; destination-port 7; limit 5; } then { dscp cs1; accept; } }
  term others { from { protocol udp; destination-port 7; } then accept; }
  term calls { from { protocol udp; destination-port 5060; } then dscp ef; }
  term video { from { dscp ef; destination-port 5060; protocol udp; family inet6; } then { dscp af41; accept; } }
  term calls-are-done { from dscp ef; then accept; }
  term rest { then { dscp cs1; accept; } } } }`)))
	t.Cleanup(func() { _ = New(nft.Exec).Apply(t.Context(), parse(t, "")) })
	count := func(class string) uint64 {
		t.Helper()
		links, err := k.Links()
		check(err)
		for _, l := range links {
			if l.Name == "eth28" {
				for _, c := range l.Shaping.Classes {
					if c.Name == class {
						return c.Packets
					}
				}
			}
		}
		t.Fatalf("no class %s", class)
		return 0
	}
	// Both families have one limit together, although they need rules of their own.
	before := count("background")
	for _, a := range to {
		c, err := net.Dial("udp", net.JoinHostPort(a, "7"))
		check(err)
		for range 20 {
			_, err = c.Write([]byte("x"))
			check(err)
		}
		_ = c.Close()
	}
	time.Sleep(20 * time.Millisecond)
	if n := count("background") - before; n < 5 || n > 7 {
		t.Errorf("%d packets, the limit is 5 per second", n)
	}
	for _, x := range []struct{ network, port, class string }{
		{"udp4", "5060", "voice"}, {"udp6", "5060", "video"}, {"udp4", "9", "background"}, {"udp6", "9", "background"},
		// Sessions must not end because of a filter.
		{"tcp4", "179", "voice"}, {"tcp6", "179", "voice"}, {"udp4", "3784", "voice"}, {"udp6", "3784", "voice"},
	} {
		before := count(x.class)
		d := net.Dialer{Timeout: 100 * time.Millisecond}
		if c, err := d.Dial(x.network, net.JoinHostPort(to[x.network[3:]], x.port)); err == nil {
			_, err = c.Write([]byte("x"))
			check(err)
			_ = c.Close()
		}
		time.Sleep(20 * time.Millisecond)
		if count(x.class) == before {
			t.Errorf("%s port %s is not %s", x.network, x.port, x.class)
		}
	}
}

func must1[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
