package netif

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/nat64"
)

// Translation connects the routing instances of IPv6 and IPv4 for NAT64.
type Translation struct {
	Prefix   netip.Prefix
	Instance string // of the IPv6 clients
	Outside  string // of IPv4
	MTU      int    // of the IPv6 side
}

const (
	// A packet grows by this much on the way from IPv4 to IPv6: 20 bytes, and 8 more if it
	// is a fragment.
	growth = 28
	// Both ends take whatever the other side may send. Routes say what fits.
	translationMTU = 65535
	// Before all others, as packets for the translation belong nowhere else.
	translationMetric = 1
	noAddress         = 1 // IN6_ADDR_GEN_MODE_NONE
	udpSegmentation   = "tx-udp-segmentation"
)

// MTU4 is the largest IPv4 packet for clients behind a link with this MTU.
func (t Translation) MTU4() int { return t.MTU - growth }

// SetTranslation creates the interfaces of NAT64 and routes packets into them, or removes
// them if t is nil. Those that are right stay, and the programs on them.
func (k Kernel) SetTranslation(t *Translation) error {
	inside, outside, err := translation()
	if err != nil {
		return err
	}
	if t == nil || inside == nil || outside == nil {
		for _, l := range []netlink.Link{inside, outside} {
			if l == nil {
				continue
			}
			if err := netlink.LinkDel(l); err != nil && !errors.Is(err, unix.ENODEV) { // the other end took it along
				return err
			}
		}
		if t == nil {
			return nil
		}
		a := netlink.NewLinkAttrs()
		a.Name, a.MTU = nat64.Device, translationMTU
		v := netlink.NewVeth(a)
		v.PeerName, v.PeerMTU = nat64.DeviceV4, translationMTU
		if err := netlink.LinkAdd(v); err != nil {
			return fmt.Errorf("create the interfaces of NAT64: %w", err)
		}
		if inside, outside, err = translation(); err != nil {
			return err
		}
		if inside == nil || outside == nil {
			return errors.New("the interfaces of NAT64 are gone")
		}
	}
	for _, x := range []struct {
		link     netlink.Link
		instance string
		to       netip.Prefix
		mtu      int
	}{{inside, t.Instance, t.Prefix, 0}, {outside, t.Outside, nat64.Inside, t.MTU4()}} {
		name := x.link.Attrs().Name
		if err := errors.Join(
			// Nobody lives there, so nobody has to be asked for addresses.
			netlink.LinkSetARPOff(x.link),
			netlink.LinkSetIP6AddrGenMode(x.link, noAddress),
			k.SetInstance(name, x.instance),
			wholeDatagrams(name),
			netlink.LinkSetUp(x.link),
			setOnlyRoute(x.link, x.instance, x.to, x.mtu),
		); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

// translation finds the two ends. Without one of them, both are nil or useless.
func translation() (inside, outside netlink.Link, err error) {
	for name, l := range map[string]*netlink.Link{nat64.Device: &inside, nat64.DeviceV4: &outside} {
		found, err := netlink.LinkByName(name)
		if errors.As(err, new(netlink.LinkNotFoundError)) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		*l = found
	}
	return inside, outside, nil
}

// wholeDatagrams makes the kernel divide large pieces of UDP before they get to the
// programs, which can only translate those of TCP.
func wholeDatagrams(name string) error {
	all, err := getFeatures(name)
	if err != nil {
		return err
	}
	return setFeatures(name, all, []string{udpSegmentation}, false)
}

// setOnlyRoute routes a prefix, and nothing else, into an interface.
func setOnlyRoute(l netlink.Link, instance string, to netip.Prefix, mtu int) error {
	family := netlink.FAMILY_V6
	if to.Addr().Is4() {
		family = netlink.FAMILY_V4
	}
	dst := toIPNet(to)
	want := &netlink.Route{LinkIndex: l.Attrs().Index, Table: table(instance), Dst: &dst, Protocol: unix.RTPROT_STATIC, Priority: translationMetric, MTU: mtu}
	// With a gateway, all destinations share one entry in the table of neighbors. Otherwise each
	// gets its own, and strangers could fill the table that BGP sessions need as well. Nobody has
	// to have this address, as nobody is asked for it.
	want.Gw = netip.MustParseAddr("fe80::1").AsSlice()
	if family == netlink.FAMILY_V4 {
		want.Gw = to.Addr().Next().AsSlice()
	}
	want.Flags = int(netlink.FLAG_ONLINK)
	have, err := whole(func() ([]netlink.Route, error) {
		return netlink.RouteListFiltered(family, &netlink.Route{LinkIndex: want.LinkIndex, Table: unix.RT_TABLE_UNSPEC, Protocol: want.Protocol}, netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
	})
	if err != nil {
		return err
	}
	for _, r := range have {
		if r.Table != want.Table || !r.Gw.Equal(want.Gw) || r.Dst == nil || r.Dst.String() != dst.String() {
			if err := netlink.RouteDel(&r); err != nil && !errors.Is(err, unix.ESRCH) {
				return err
			}
		}
	}
	return netlink.RouteReplace(want)
}

func isTranslation(name string) bool { return name == nat64.Device || name == nat64.DeviceV4 }
