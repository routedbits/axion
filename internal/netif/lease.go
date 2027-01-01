package netif

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/dhcp"
	"github.com/routedbits/axion/internal/vrf"
)

const (
	// RouteDHCP is the origin of routes from DHCP.
	RouteDHCP = unix.RTPROT_DHCP
	// RouteRA is the origin of routes from router advertisements.
	RouteRA = unix.RTPROT_RA
	// learnedMetric makes routes of BIRD win. The kernel uses the same for
	// routes from router advertisements.
	learnedMetric = 1024
)

func table(instance string) int {
	if instance == "" {
		return unix.RT_TABLE_MAIN
	}
	return vrf.Table(instance)
}

// Dynamic implements dhcp.Net.
func (Kernel) Dynamic(name string) (out []netip.Prefix, err error) {
	err = withLink(name, func(l netlink.Link) error {
		addrs, err := whole(func() ([]netlink.Addr, error) { return netlink.AddrList(l, netlink.FAMILY_ALL) })
		for _, a := range addrs {
			if dynamic(a) {
				out = append(out, toPrefix(*a.IPNet))
			}
		}
		return err
	})
	return out, err
}

// dynamic tells whether an address has a limited lifetime.
func dynamic(a netlink.Addr) bool { return a.Flags&unix.IFA_F_PERMANENT == 0 }

// SetLease implements dhcp.Net.
func (k Kernel) SetLease(d dhcp.Lease) error {
	return withLink(d.Interface, func(l netlink.Link) error {
		n := toIPNet(d.Address)
		static, err := whole(func() ([]netlink.Addr, error) { return netlink.AddrList(l, netlink.FAMILY_ALL) })
		if err != nil {
			return err
		}
		if slices.ContainsFunc(static, func(a netlink.Addr) bool { return !dynamic(a) && toPrefix(*a.IPNet).Addr() == d.Address.Addr() }) {
			// It would get a lifetime, and be gone with the lease.
			return fmt.Errorf("address %s is configured on the interface already", d.Address.Addr())
		}
		// The largest number means forever, which is for static addresses.
		seconds := min(max(int(time.Until(d.Expires).Seconds()), 1), math.MaxInt32)
		addr := &netlink.Addr{IPNet: &n, ValidLft: seconds, PreferedLft: seconds}
		routes := d.Routes
		if d.Address.Addr().Is6() {
			addr.Flags = unix.IFA_F_NODAD
		} else {
			// The kernel would prefer the route to this network to all others,
			// also to those of BGP. So it is added with the ones below.
			addr.Flags = unix.IFA_F_NOPREFIXROUTE
			if !d.Address.IsSingleIP() {
				routes = append([]dhcp.Route{{Destination: d.Address.Masked()}}, routes...)
			}
		}
		if err := netlink.AddrReplace(l, addr); err != nil {
			return fmt.Errorf("address %s: %w", d.Address, err)
		}
		// Left behind by an earlier run of this program.
		if d.Address.Addr().Is4() {
			old, err := k.Dynamic(d.Interface)
			if err != nil {
				return err
			}
			for _, p := range old {
				if p.Addr().Is4() && p != d.Address {
					if err := k.DelAddress(d.Interface, p); err != nil {
						return err
					}
				}
			}
			if err := dropRoutes(l, d.Instance, netlink.FAMILY_V4, RouteDHCP, routes); err != nil {
				return err
			}
		}
		var errs []error
		for _, r := range routes {
			dst := toIPNet(r.Destination)
			route := &netlink.Route{LinkIndex: l.Attrs().Index, Dst: &dst, Table: table(d.Instance), Protocol: RouteDHCP, Priority: learnedMetric, Src: d.Address.Addr().AsSlice()}
			if r.Gateway.IsValid() {
				route.Gw = r.Gateway.AsSlice()
				// Many providers assign a single address, and a gateway that
				// is not in the same network.
				if !d.Address.Contains(r.Gateway) {
					route.Flags = int(netlink.FLAG_ONLINK)
				}
			} else {
				route.Scope = netlink.SCOPE_LINK
			}
			if err := netlink.RouteReplace(route); err != nil {
				errs = append(errs, fmt.Errorf("route to %s: %w", r.Destination, err))
			}
		}
		return errors.Join(errs...)
	})
}

// dropRoutes removes the routes of an origin, except those to keep.
func dropRoutes(l netlink.Link, instance string, family, protocol int, keep []dhcp.Route) error {
	routes, err := whole(func() ([]netlink.Route, error) {
		return netlink.RouteListFiltered(family,
			&netlink.Route{LinkIndex: l.Attrs().Index, Table: table(instance), Protocol: netlink.RouteProtocol(protocol)},
			netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
	})
	if err != nil {
		return err
	}
	var errs []error
	for _, r := range routes {
		if r.Dst != nil && slices.ContainsFunc(keep, func(k dhcp.Route) bool { return k.Destination == toPrefix(*r.Dst) }) {
			continue
		}
		if err := netlink.RouteDel(&r); err != nil && !errors.Is(err, unix.ESRCH) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// DropLease implements dhcp.Net.
func (k Kernel) DropLease(d dhcp.Lease) error {
	err := withLink(d.Interface, func(l netlink.Link) error {
		if d.Address.Addr().Is4() {
			return dropRoutes(l, d.Instance, netlink.FAMILY_V4, RouteDHCP, nil)
		}
		return nil
	})
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return nil
	}
	return errors.Join(err, k.DelAddress(d.Interface, d.Address))
}

// SetAdvertised implements Backend.
func (k Kernel) SetAdvertised(name string, routes, addresses bool) error {
	value := func(on bool, yes string) string {
		if on {
			return yes
		}
		return "0"
	}
	changed := false
	// 2 accepts advertisements although this is a router itself.
	for _, s := range [][2]string{{"accept_ra", value(routes, "2")}, {"autoconf", value(addresses, "1")}} {
		file := filepath.Join("/proc/sys/net/ipv6/conf", name, s[0])
		if readLine(file) == s[1] {
			continue
		}
		if err := os.WriteFile(file, []byte(s[1]), 0o644); err != nil {
			// Without IPv6 there is nothing to refuse, and in a container
			// without privileges it is up to the runtime.
			if !routes && (errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.EROFS)) {
				return nil
			}
			return err
		}
		changed = true
	}
	switch {
	case !changed:
		return nil
	case routes:
		return solicit(name)
	}
	return withLink(name, func(l netlink.Link) error {
		instance := ""
		if m := l.Attrs().MasterIndex; m != 0 {
			master, err := netlink.LinkByIndex(m)
			if err != nil {
				return err
			}
			instance = vrf.FromDevice(master.Attrs().Name)
		}
		return dropRoutes(l, instance, netlink.FAMILY_V6, RouteRA, nil)
	})
}

// solicit asks for an advertisement. The kernel only does so when an interface
// comes up, and routers may otherwise take minutes.
func solicit(name string) error {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	c, err := icmp.ListenPacket("ip6:ipv6-icmp", "::")
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	b, err := (&icmp.Message{Type: ipv6.ICMPTypeRouterSolicitation, Body: &icmp.RawBody{Data: make([]byte, 4)}}).Marshal(nil)
	if err != nil {
		return err
	}
	p := c.IPv6PacketConn()
	_, err = p.WriteTo(b, &ipv6.ControlMessage{HopLimit: 255, IfIndex: ifi.Index}, &net.IPAddr{IP: net.ParseIP("ff02::2"), Zone: name})
	if errors.Is(err, unix.ENETDOWN) || errors.Is(err, unix.EADDRNOTAVAIL) || errors.Is(err, unix.ENETUNREACH) {
		return nil // it is not up yet, so the kernel will do it
	}
	return err
}

// behindAll is a metric behind that of all routes of BIRD and of DHCP.
const behindAll = 1 << 16

// unassigned are addresses that nobody announces: only default routes match.
var unassigned = []net.IP{net.ParseIP("240.0.0.1"), net.ParseIP("4000::1")}

// DemoteDefaultRoutes makes default routes that others have set the last
// resort. Container runtimes give them the best metric, so that the kernel
// would not use a default route of the router. It asks for the route in use
// only, as there may be a million others.
func DemoteDefaultRoutes() error {
	var errs []error
	for _, ip := range unassigned {
		for range 8 { // there may be several
			l, err := netlink.RouteGetWithOptions(ip, &netlink.RouteGetOptions{FIBMatch: true})
			if err != nil || len(l) != 1 { // there is none, or it drops packets
				break
			}
			old := l[0]
			if old.Priority >= behindAll || old.Dst != nil && toPrefix(*old.Dst).Bits() != 0 ||
				slices.Contains([]netlink.RouteProtocol{unix.RTPROT_BIRD, RouteDHCP, RouteRA}, old.Protocol) {
				break
			}
			r := old
			r.Priority = behindAll
			// The new one comes first: a failure must not cut anybody off.
			if err := netlink.RouteReplace(&r); err != nil {
				errs = append(errs, err)
				break
			}
			if err := netlink.RouteDel(&old); err != nil {
				errs = append(errs, err)
				break
			}
		}
	}
	return errors.Join(errs...)
}

// DefaultRoute is a way to everywhere.
type DefaultRoute struct {
	Prefix    netip.Prefix
	Gateway   netip.Addr // may be missing
	Interface string
}

// LastResorts returns the default routes of others that are in use, because the
// router has none of its own, see DemoteDefaultRoutes.
func LastResorts() (out []DefaultRoute) {
	for i, ip := range unassigned {
		l, err := netlink.RouteGetWithOptions(ip, &netlink.RouteGetOptions{FIBMatch: true})
		if err != nil || len(l) != 1 || l[0].Priority != behindAll {
			continue
		}
		link, err := netlink.LinkByIndex(l[0].LinkIndex)
		if err != nil {
			continue
		}
		d := DefaultRoute{Prefix: netip.PrefixFrom([]netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()}[i], 0), Interface: link.Attrs().Name}
		if gw, ok := netip.AddrFromSlice(l[0].Gw); ok {
			d.Gateway = gw.Unmap()
		}
		out = append(out, d)
	}
	return out
}
