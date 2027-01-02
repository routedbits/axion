package netif

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/nat64"
)

// TestNeighbors: the table of neighbors belongs to BGP sessions as well, so it must not grow
// with the hosts that clients talk to, or with the clients.
func TestNeighbors(t *testing.T) {
	k := requireNamespace(t)
	must(t, k.SetTranslation(&Translation{Prefix: nat64.WellKnown, MTU: 1500}))
	defer func() { must(t, k.SetTranslation(nil)) }()
	must(t, k.Create("dum95", Dummy))
	defer func() { must(t, k.Delete("dum95")) }()
	must(t, k.SetUp("dum95", true))
	must(t, k.AddAddress("dum95", netip.MustParsePrefix("2001:db8:95::1/128")))
	must(t, k.AddAddress("dum95", netip.MustParsePrefix("192.0.2.95/32")))
	for i := range 50 {
		for _, to := range []string{fmt.Sprintf("[64:ff9b::198.51.100.%d]:9", i), fmt.Sprintf("240.0.1.%d:9", i)} {
			c, err := net.Dial("udp", to)
			for end := time.Now().Add(5 * time.Second); err != nil && time.Now().Before(end); c, err = net.Dial("udp", to) {
				time.Sleep(50 * time.Millisecond) // IPv6 addresses take a moment
			}
			must(t, err)
			_, err = c.Write([]byte("x"))
			must(t, err)
			must(t, c.Close())
		}
	}
	for name, family := range map[string]int{nat64.Device: netlink.FAMILY_V6, nat64.DeviceV4: netlink.FAMILY_V4} {
		l, err := netlink.LinkByName(name)
		must(t, err)
		list, err := netlink.NeighListExecute(netlink.Ndmsg{Family: uint8(family), Index: uint32(l.Attrs().Index)})
		must(t, err)
		if len(list) != 1 {
			t.Errorf("%s has %d neighbors after packets to 50 hosts", name, len(list))
		}
	}
}

// TestTranslation asks the kernel for the interfaces and routes of NAT64.
func TestTranslation(t *testing.T) {
	k := requireNamespace(t)
	if err := k.CreateInstance("nat64in"); errors.Is(err, unix.EOPNOTSUPP) {
		t.Skip("this kernel has no VRF module loaded")
	} else {
		must(t, err)
	}
	defer func() { must(t, k.Delete("vrf-nat64in")) }()
	defer func() { must(t, k.SetTranslation(nil)) }()
	routes := func(device string, family, table int) (out []netlink.Route) {
		t.Helper()
		l, err := netlink.LinkByName(device)
		must(t, err)
		all, err := netlink.RouteListFiltered(family, &netlink.Route{LinkIndex: l.Attrs().Index, Table: table, Protocol: unix.RTPROT_STATIC}, netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
		must(t, err)
		return all
	}
	index := 0
	for _, x := range []struct {
		Translation
		table int
	}{
		{Translation{Prefix: nat64.WellKnown, MTU: 1500}, unix.RT_TABLE_MAIN},
		{Translation{Prefix: netip.MustParsePrefix("2001:db8:64::/96"), MTU: 1400, Instance: "nat64in"}, tableOf(t, "vrf-nat64in")},
		{Translation{Prefix: nat64.WellKnown, MTU: 1500}, unix.RT_TABLE_MAIN},
	} {
		for range 2 { // again changes nothing
			must(t, k.SetTranslation(&x.Translation))
			l, err := netlink.LinkByName(nat64.Device)
			must(t, err)
			if index != 0 && l.Attrs().Index != index {
				t.Error("the interface was made again")
			}
			index = l.Attrs().Index
			if r := routes(nat64.Device, netlink.FAMILY_V6, x.table); len(r) != 1 || r[0].Dst.String() != x.Prefix.String() {
				t.Errorf("IPv6 routes of %+v: %v", x, r)
			}
			if r := routes(nat64.DeviceV4, netlink.FAMILY_V4, unix.RT_TABLE_MAIN); len(r) != 1 || r[0].Dst.String() != "240.0.0.0/5" || r[0].MTU != x.MTU-28 {
				t.Errorf("IPv4 routes of %+v: %v", x, r)
			}
		}
	}
	links, err := k.Links()
	must(t, err)
	found := 0
	for _, l := range links {
		if l.Kind == NAT64 {
			found++
			if !l.Up || l.Instance != "" {
				t.Errorf("%+v", l)
			}
		}
	}
	if found != 2 {
		t.Errorf("%d interfaces", found)
	}
	must(t, k.SetTranslation(nil))
	must(t, k.SetTranslation(nil))
	if _, err := netlink.LinkByName(nat64.Device); err == nil {
		t.Error("the interface is still there")
	}
}
