package netif

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/routedbits/axion/internal/testutil"
)

// TestClearNeighbors: the kernel forgets what was asked for, and nothing else.
func TestClearNeighbors(t *testing.T) {
	testutil.RequireNamespace(t)
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "clear0"}, PeerName: "clear1"}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(veth) })
	if err := netlink.LinkAdd(&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "clear0.5", ParentIndex: veth.Attrs().Index}, VlanId: 5}); err != nil {
		t.Fatal(err)
	}
	names := []string{"clear0", "clear1", "clear0.5"}
	for _, name := range names {
		if err := (Kernel{}).SetUp(name, true); err != nil {
			t.Fatal(err)
		}
	}
	var k Kernel
	left := func() string {
		t.Helper()
		all, err := k.Neighbors()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, n := range all {
			if strings.HasPrefix(n.Interface, "clear") {
				out = append(out, n.Interface[5:]+"/"+n.Address.String())
			}
		}
		return strings.Join(out, " ")
	}
	until := func(what string, f func() bool) {
		t.Helper()
		for end := time.Now().Add(30 * time.Second); !f(); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("not in time: %s, neighbors %s", what, left())
			}
		}
	}
	// The kernel notices later that a cable is connected at both ends, and forgets neighbors
	// on one that is not.
	for _, name := range names {
		until(name+" is up", func() bool {
			l, err := netlink.LinkByName(name)
			return err == nil && l.Attrs().OperState == netlink.OperUp
		})
	}
	until("all neighbors are known", func() bool {
		for _, name := range names {
			l, err := netlink.LinkByName(name)
			if err != nil {
				t.Fatal(err)
			}
			for address, state := range map[string]int{"192.0.2.1": netlink.NUD_STALE, "192.0.2.2": netlink.NUD_STALE, "2001:db8::1": netlink.NUD_STALE, "fe80::1": netlink.NUD_STALE, "192.0.2.9": netlink.NUD_PERMANENT} {
				if err := netlink.NeighSet(&netlink.Neigh{LinkIndex: l.Attrs().Index, IP: net.ParseIP(address), HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}, State: state}); err != nil {
					t.Fatal(err)
				}
			}
		}
		return len(strings.Fields(left())) == 15
	})
	address := netip.MustParseAddr
	for _, step := range []struct {
		q    NeighborQuery
		n    int
		err  string
		left int
	}{
		{NeighborQuery{}, 0, "an address or an interface is needed", 15},
		{NeighborQuery{Instance: "red"}, 0, "an address or an interface is needed", 15},
		{NeighborQuery{Address: address("192.0.2.1"), Instance: "red"}, 0, "there is no neighbor 192.0.2.1", 15},
		{NeighborQuery{Interface: "clear7"}, 0, "there is no interface clear7", 15},
		{NeighborQuery{Address: address("192.0.2.1"), Interface: "clear0"}, 1, "", 14},
		{NeighborQuery{Address: address("2001:db8::1")}, 3, "", 11},
		{NeighborQuery{Address: address("192.0.2.9")}, 0, "192.0.2.9 is permanent", 11}, // the system needs it
		{NeighborQuery{Address: address("fe80::1%clear0"), Interface: "clear1"}, 0, "fe80::1%clear0 is not on clear1", 11},
		{NeighborQuery{Address: address("fe80::1%clear0")}, 1, "", 10},
		{NeighborQuery{Interface: "clear0.5"}, 3, "", 7},
		{NeighborQuery{Interface: "clear1"}, 3, "", 4},
		{NeighborQuery{Interface: "clear1"}, 0, "", 4},
	} {
		got := ""
		n, err := k.ClearNeighbors(step.q)
		if err != nil {
			got = err.Error()
		}
		if l := left(); n != step.n || got != step.err || len(strings.Fields(l)) != step.left {
			t.Errorf("%+v: %d, %v, left %s", step.q, n, err, l)
		}
	}
}
