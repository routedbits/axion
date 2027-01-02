package netif

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/routedbits/axion/internal/vrf"
)

const sysfs = "/sys"

// Kernel is the Backend for the running system.
type Kernel struct{}

// whole asks the kernel for a list again if something has changed meanwhile, as entries may be
// missing then.
func whole[T any](list func() ([]T, error)) (out []T, err error) {
	for pause := time.Millisecond; ; pause *= 2 {
		if out, err = list(); !errors.Is(err, netlink.ErrDumpInterrupted) || pause > 200*time.Millisecond {
			return out, err
		}
		time.Sleep(pause)
	}
}

// perFamily makes a list for IPv4 and one for IPv6. If the kernel makes both at once, it forgets
// in between that something was missing in the first one.
func perFamily[T any](list func(family int) ([]T, error)) (out []T, err error) {
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		l, err := whole(func() ([]T, error) { return list(family) })
		if err != nil {
			return nil, err
		}
		out = append(out, l...)
	}
	return out, nil
}

// listAddresses lists those of an interface, or all if it is nil.
func listAddresses(l netlink.Link) ([]netlink.Addr, error) {
	return perFamily(func(family int) ([]netlink.Addr, error) { return netlink.AddrList(l, family) })
}

// Own tells whether an address is one of this machine, in any routing instance.
//
// A list of the addresses is not enough: since the kernel makes it without stopping changes, one
// that stays can be missing when another one is removed, and nothing tells. So the kernel is also
// asked for the address itself, which finds those of interfaces that are up.
func Own(ip netip.Addr) (bool, error) {
	list, err := listAddresses(nil)
	if err != nil {
		return false, fmt.Errorf("list addresses: %w", err)
	}
	if slices.ContainsFunc(list, func(a netlink.Addr) bool { return toPrefix(*a.IPNet).Addr() == ip }) {
		return true, nil
	}
	return routedHere(ip)
}

// routedHere tells whether packets to an address end in this machine.
func routedHere(ip netip.Addr) (bool, error) {
	links, err := whole(netlink.LinkList)
	if err != nil {
		return false, fmt.Errorf("list interfaces: %w", err)
	}
	// Members of an instance that is removed move to the default one, which is therefore last.
	instances := []int{}
	for _, l := range links {
		if l.Type() == "vrf" {
			instances = append(instances, l.Attrs().Index)
		}
	}
	for _, index := range append(instances, 0) {
		routes, err := netlink.RouteGetWithOptions(ip.AsSlice(), &netlink.RouteGetOptions{OifIndex: index})
		switch {
		case errors.Is(err, unix.ENETUNREACH), errors.Is(err, unix.EHOSTUNREACH), errors.Is(err, unix.EINVAL), errors.Is(err, unix.EACCES):
			continue // no route, or one that discards. The own addresses come before all others.
		case errors.Is(err, unix.ENODEV):
			continue // the instance was just removed
		case err != nil:
			return false, fmt.Errorf("look up %s: %w", ip, err)
		}
		if slices.ContainsFunc(routes, func(r netlink.Route) bool { return r.Type == unix.RTN_LOCAL }) {
			return true, nil
		}
	}
	return false, nil
}

// Interfaces is net.Interfaces, but never leaves one out.
func Interfaces() ([]net.Interface, error) {
	links, err := whole(netlink.LinkList)
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	out := make([]net.Interface, 0, len(links))
	for _, l := range links {
		a := l.Attrs()
		out = append(out, net.Interface{Index: a.Index, MTU: a.MTU, Name: a.Name, HardwareAddr: a.HardwareAddr, Flags: a.Flags})
	}
	return out, nil
}

// Links implements Backend. Only kinds that can be configured are listed.
func (Kernel) Links() ([]Link, error) {
	links, err := whole(netlink.LinkList)
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	queues, err := shapers()
	if err != nil {
		return nil, err
	}
	names, bonds := map[int]string{}, map[int]*BondState{}
	for _, l := range links {
		names[l.Attrs().Index] = l.Attrs().Name
		if b, ok := l.(*netlink.Bond); ok {
			bonds[b.Index] = bondState(b)
		}
	}
	members, err := ports(names)
	if err != nil {
		return nil, err
	}
	var out []Link
	for _, l := range links {
		a := l.Attrs()
		kind, tunnel := carrier(l, vrf.FromDevice(names[a.ParentIndex]))
		if tunnel == nil {
			kind = kindOf(l)
		}
		if a.Flags&net.FlagLoopback != 0 || kind == "" || kind == Bridge && !bridgeNames.MatchString(a.Name) {
			continue
		}
		var session *L2TPSession
		if kind == L2TP {
			if session = l2tpOf(a.Name); session == nil {
				continue // of somebody else who shares the network with a container
			}
		}
		var vxlan *VXLANSegment
		var remotes []netip.Addr
		if v, ok := l.(*netlink.Vxlan); ok {
			if !vxlanNames.MatchString(a.Name) {
				continue // of somebody else who shares the network with a container
			}
			vxlan, remotes = segment(v, names)
		}
		link := Link{
			VXLAN: vxlan, Remotes: remotes,
			L2TP: session,
			Name: a.Name, Index: a.Index, Kind: kind, Tunnel: tunnel, Up: a.Flags&net.FlagUp != 0, MTU: a.MTU, MAC: a.HardwareAddr.String(),
			Carrier:   a.RawFlags&unix.IFF_LOWER_UP != 0 && a.RawFlags&unix.IFF_RUNNING != 0,
			Addresses: []netip.Prefix{}, Instance: vrf.FromDevice(names[a.MasterIndex]), Shaping: queues[a.Index],
			Bond: bonds[a.Index],
			Port: members[a.Index],
		}
		if s, ok := a.Slave.(*netlink.BondSlave); ok && bonds[a.MasterIndex] != nil {
			link.Member = member(s, names[a.MasterIndex], bonds[a.MasterIndex].LACP)
		}
		if v, ok := l.(*netlink.Vlan); ok {
			link.VLAN = &VLANTag{Parent: names[a.ParentIndex], ID: v.VlanId, Protocol: Dot1Q}
			if v.VlanProtocol == netlink.VLAN_PROTOCOL_8021AD {
				link.VLAN.Protocol = Dot1AD
			}
		}
		if s := a.Statistics; s != nil {
			link.Counters = Counters{
				RxBytes: s.RxBytes, TxBytes: s.TxBytes, RxPackets: s.RxPackets, TxPackets: s.TxPackets,
				RxErrors: s.RxErrors, TxErrors: s.TxErrors, RxDropped: s.RxDropped, TxDropped: s.TxDropped,
				Multicast: s.Multicast, RxCRC: s.RxCrcErrors, RxFrame: s.RxFrameErrors, RxLength: s.RxLengthErrors,
				RxOverrun: overruns(s),
				TxCarrier: s.TxCarrierErrors, TxAborted: s.TxAbortedErrors, TxOverrun: s.TxFifoErrors, Collisions: s.Collisions,
			}
		}
		link.CarrierChanges, _ = strconv.Atoi(readLine(filepath.Join(sysfs, "class/net", a.Name, "carrier_changes")))
		if slot := slotOf(sysfs, a.Name); slot != "" {
			h := &Hardware{Slot: path.Base(slot), PermanentMAC: a.PermHWAddr.String()}
			if d, err := os.Readlink(filepath.Join(sysfs, "class/net", a.Name, "device/driver")); err == nil {
				h.Driver = filepath.Base(d)
			}
			if m, err := getLinkSettings(a.Name); err == nil {
				h.LinkMode = m.mode()
			}
			link.Hardware = h
		}
		addrs, err := listAddresses(l)
		if err != nil {
			return nil, fmt.Errorf("list addresses of %s: %w", a.Name, err)
		}
		if tunnel != nil {
			link.MAC = "" // the kernel puts an address of the tunnel there
		}
		for _, ad := range addrs {
			link.Addresses = append(link.Addresses, toPrefix(*ad.IPNet))
			if dynamic(ad) {
				link.Dynamic = append(link.Dynamic, toPrefix(*ad.IPNet))
			}
			// AddAddress turns duplicate detection off, the kernel does not.
			if p := toPrefix(*ad.IPNet); p.Addr().Is6() && p.Addr().IsLinkLocalUnicast() && ad.Flags&unix.IFA_F_NODAD != 0 && p != LinkLocal(link.MAC) {
				link.Assigned = append(link.Assigned, p)
			}
		}
		out = append(out, link)
	}
	slices.SortFunc(out, func(a, b Link) int {
		return cmp.Or(cmp.Compare(order(a), order(b)), compareNames(a.Name, b.Name))
	})
	return out, nil
}

// LinkLocal is the address that the kernel makes from a MAC address. It is not valid for
// interfaces without one.
func LinkLocal(mac string) netip.Prefix {
	m, err := net.ParseMAC(mac)
	if err != nil || len(m) != 6 {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(netip.AddrFrom16([16]byte{0: 0xfe, 1: 0x80, 8: m[0] ^ 2, 9: m[1], 10: m[2], 11: 0xff, 12: 0xfe, 13: m[3], 14: m[4], 15: m[5]}), 64)
}

// order puts VLANs behind the card or bond that they belong to.
func order(l Link) int {
	if card := strings.Split(l.Name, ".")[0]; l.Kind == VLAN && l2tpNames.MatchString(card) {
		return order(Link{Kind: L2TP})
	} else if l.Kind == VLAN && vxlanNames.MatchString(card) {
		return order(Link{Kind: VXLAN})
	}
	if l.Kind == VLAN {
		if l.VLAN != nil && strings.HasPrefix(l.VLAN.Parent, Bond) {
			return order(Link{Kind: Bond})
		}
		if l.VLAN != nil && strings.HasPrefix(l.VLAN.Parent, Bridge) {
			return order(Link{Kind: Bridge})
		}
		return order(Link{Kind: Ethernet})
	}
	return slices.Index([]string{Ethernet, Bond, Bridge, L2TP, VXLAN, Dummy, GRE, IPIP, WireGuard, NAT64, VRF}, l.Kind)
}

// compareNames compares numbers in names by their value: eth0, eth0.5,
// eth0.10, eth1, eth10.
func compareNames(a, b string) int {
	return slices.CompareFunc(strings.Split(a, "."), strings.Split(b, "."), func(x, y string) int {
		return cmp.Or(cmp.Compare(len(x), len(y)), cmp.Compare(x, y))
	})
}

func kindOf(l netlink.Link) string {
	switch l.Type() {
	case Dummy, WireGuard, VRF, VLAN, VXLAN, Bond, Bridge:
		return l.Type()
	case "device", "veth", "macvlan": // the latter in containers
		if l2tpNames.MatchString(l.Attrs().Name) {
			return L2TP
		}
		if isTranslation(l.Attrs().Name) {
			return NAT64
		}
		return Ethernet
	}
	return "" // such as the fallback tunnels that some modules create
}

func toPrefix(n net.IPNet) netip.Prefix {
	a, _ := netip.AddrFromSlice(n.IP)
	ones, _ := n.Mask.Size()
	return netip.PrefixFrom(a.Unmap(), ones)
}

func toIPNet(p netip.Prefix) net.IPNet {
	return net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// Create implements Backend.
func (Kernel) Create(name, kind string) error {
	a := netlink.NewLinkAttrs()
	a.Name = name
	switch kind {
	case Dummy:
		return netlink.LinkAdd(&netlink.Dummy{LinkAttrs: a})
	case WireGuard:
		return netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: a})
	}
	return fmt.Errorf("cannot create interfaces of kind %q", kind)
}

// CreateVLAN implements Backend.
func (Kernel) CreateVLAN(name string, tag VLANTag) error {
	return withLink(tag.Parent, func(p netlink.Link) error {
		a := netlink.NewLinkAttrs()
		a.Name, a.ParentIndex = name, p.Attrs().Index
		v := &netlink.Vlan{LinkAttrs: a, VlanId: tag.ID, VlanProtocol: netlink.VLAN_PROTOCOL_8021Q}
		if tag.Protocol == Dot1AD {
			v.VlanProtocol = netlink.VLAN_PROTOCOL_8021AD
		}
		err := netlink.LinkAdd(v)
		if errors.Is(err, unix.EOPNOTSUPP) {
			return fmt.Errorf("the kernel has no support for VLANs, module 8021q: %w", err)
		}
		return err
	})
}

func withLink(name string, f func(netlink.Link) error) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	return f(l)
}

const (
	// Both are lower than any route that may be configured.
	lastResort     = 4278198272
	markRule       = 900 // and the next one, before the rule of the instances, which has 1000
	localRule      = 32765
	defaultRuleOld = 0
)

// CreateInstance implements Backend.
func (k Kernel) CreateInstance(name string) error {
	if err := localLast(); err != nil {
		return fmt.Errorf("change the order of routing rules: %w", err)
	}
	a := netlink.NewLinkAttrs()
	a.Name = vrf.Device(name)
	table := vrf.Table(name)
	if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: a, Table: uint32(table)}); err != nil {
		return err
	}
	if err := k.SetUp(a.Name, true); err != nil {
		return err
	}
	// Without these, packets without a route in the instance would try the
	// table of the default instance.
	var errs []error
	for _, dst := range []string{"0.0.0.0/0", "::/0"} {
		n := toIPNet(netip.MustParsePrefix(dst))
		errs = append(errs, netlink.RouteReplace(&netlink.Route{Dst: &n, Table: table, Type: unix.RTN_UNREACHABLE, Priority: lastResort}))
	}
	return errors.Join(errs...)
}

// localLast moves the lookup of the default instance's own addresses behind
// that of the instances. Otherwise they would be reachable from everywhere,
// and hide the same addresses in an instance.
func localLast() error {
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rules, err := whole(func() ([]netlink.Rule, error) { return netlink.RuleList(family) })
		if err != nil {
			return err
		}
		var first, last *netlink.Rule
		for i, r := range rules {
			if r.Table == unix.RT_TABLE_LOCAL {
				switch r.Priority {
				case localRule:
					last = &rules[i]
				case -1, defaultRuleOld:
					first = &rules[i]
				}
			}
		}
		if last == nil {
			r := netlink.NewRule()
			r.Family, r.Table, r.Priority = family, unix.RT_TABLE_LOCAL, localRule
			if err := netlink.RuleAdd(r); err != nil {
				return err
			}
		}
		if first != nil {
			r := netlink.NewRule()
			r.Family, r.Table, r.Priority = family, unix.RT_TABLE_LOCAL, defaultRuleOld
			if err := netlink.RuleDel(r); err != nil {
				return err
			}
		}
	}
	return nil
}

// SetInstance implements Backend.
func (Kernel) SetInstance(name, instance string) error {
	return withLink(name, func(l netlink.Link) error {
		if instance == "" {
			return netlink.LinkSetNoMaster(l)
		}
		return withLink(vrf.Device(instance), func(m netlink.Link) error { return netlink.LinkSetMaster(l, m) })
	})
}

// Delete implements Backend.
func (Kernel) Delete(name string) error {
	if l2tpNames.MatchString(name) {
		l2tp.changing.Lock()
		defer l2tp.changing.Unlock()
		return endL2TP(name)
	}
	vxlanRemotes.Lock()
	delete(vxlanRemotes.of, name)
	vxlanRemotes.Unlock()
	return withLink(name, netlink.LinkDel)
}

// SetMTU implements Backend.
func (Kernel) SetMTU(name string, mtu int) error {
	return withLink(name, func(l netlink.Link) error { return netlink.LinkSetMTU(l, mtu) })
}

// SetUp implements Backend.
func (Kernel) SetUp(name string, up bool) error {
	if up {
		return withLink(name, netlink.LinkSetUp)
	}
	return withLink(name, netlink.LinkSetDown)
}

// SetMAC implements Backend. Cards that cannot change their address while they
// are active are interrupted.
func (k Kernel) SetMAC(name, mac string) error {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return err
	}
	set := func(l netlink.Link) error { return netlink.LinkSetHardwareAddr(l, hw) }
	if err = withLink(name, set); !errors.Is(err, unix.EBUSY) {
		return err
	}
	if err := k.SetUp(name, false); err != nil {
		return err
	}
	return errors.Join(withLink(name, set), k.SetUp(name, true))
}

// SetLinkMode implements Backend.
func (Kernel) SetLinkMode(name string, m LinkMode) error {
	s, err := getLinkSettings(name)
	if err != nil {
		return err
	}
	return s.set(name, m)
}

// AddAddress implements Backend.
func (Kernel) AddAddress(name string, a netip.Prefix) error {
	return withLink(name, func(l netlink.Link) error {
		n := toIPNet(a)
		addr := &netlink.Addr{IPNet: &n}
		if a.Addr().Is6() {
			// A router must not lose its addresses to a transient duplicate,
			// and BGP must be able to bind to them immediately.
			addr.Flags = unix.IFA_F_NODAD
		}
		return netlink.AddrReplace(l, addr)
	})
}

// DelAddress implements Backend.
func (Kernel) DelAddress(name string, a netip.Prefix) error {
	return withLink(name, func(l netlink.Link) error {
		n := toIPNet(a)
		err := netlink.AddrDel(l, &netlink.Addr{IPNet: &n})
		// It went away together with its primary address, or with IPv6, which the kernel
		// turns off if the MTU is too small.
		if errors.Is(err, unix.EADDRNOTAVAIL) || errors.Is(err, unix.ENXIO) && a.Addr().Is6() {
			return nil
		}
		return err
	})
}

// SetTunnel implements Backend. Peers that stay keep their session.
func (Kernel) SetTunnel(name string, t Tunnel) error {
	c, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	dev, err := c.Device(name)
	if err != nil {
		return err
	}
	cfg, err := tunnelConfig(t, dev)
	if err != nil {
		return err
	}
	return c.ConfigureDevice(name, cfg)
}

func tunnelConfig(t Tunnel, current *wgtypes.Device) (wgtypes.Config, error) {
	key, err := wgtypes.ParseKey(t.PrivateKey)
	if err != nil {
		return wgtypes.Config{}, err
	}
	cfg := wgtypes.Config{PrivateKey: &key}
	// Even the same mark makes the kernel forget which of our addresses the
	// peers use.
	if mark := int(t.Mark); mark != current.FirewallMark {
		cfg.FirewallMark = &mark
	}
	if t.ListenPort != 0 {
		cfg.ListenPort = &t.ListenPort
	}
	wanted := map[wgtypes.Key]bool{}
	for _, p := range t.Peers {
		pub, err := wgtypes.ParseKey(p.PublicKey)
		if err != nil {
			return cfg, err
		}
		// The zero key means "no preshared key" and clears an old one.
		var psk wgtypes.Key
		if p.PresharedKey != "" {
			if psk, err = wgtypes.ParseKey(p.PresharedKey); err != nil {
				return cfg, err
			}
		}
		pc := wgtypes.PeerConfig{
			PublicKey: pub, PresharedKey: &psk, ReplaceAllowedIPs: true, PersistentKeepaliveInterval: &p.Keepalive,
		}
		if p.Endpoint.IsValid() {
			pc.Endpoint = net.UDPAddrFromAddrPort(p.Endpoint)
		}
		for _, a := range p.AllowedIPs {
			pc.AllowedIPs = append(pc.AllowedIPs, toIPNet(a))
		}
		wanted[pub] = true
		cfg.Peers = append(cfg.Peers, pc)
	}
	for _, p := range current.Peers {
		if !wanted[p.PublicKey] {
			cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: p.PublicKey, Remove: true})
		}
	}
	return cfg, nil
}

// Tunnels implements Backend.
func (Kernel) Tunnels() ([]TunnelStatus, error) {
	out := []TunnelStatus{}
	c, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	devs, err := c.Devices()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, d := range devs {
		s := TunnelStatus{Name: d.Name, PublicKey: d.PublicKey.String(), ListenPort: d.ListenPort, Peers: []PeerStatus{}}
		for _, p := range d.Peers {
			s.Peers = append(s.Peers, peerStatus(p))
		}
		out = append(out, s)
	}
	return out, nil
}

func peerStatus(p wgtypes.Peer) PeerStatus {
	s := PeerStatus{
		PublicKey: p.PublicKey.String(), LastHandshake: p.LastHandshakeTime,
		RxBytes: p.ReceiveBytes, TxBytes: p.TransmitBytes, AllowedIPs: []netip.Prefix{},
	}
	if p.LastHandshakeTime.Unix() <= 0 {
		s.LastHandshake = time.Time{}
	}
	if p.Endpoint != nil {
		s.Endpoint = p.Endpoint.String()
	}
	for _, a := range p.AllowedIPs {
		s.AllowedIPs = append(s.AllowedIPs, toPrefix(a))
	}
	return s
}

// GenerateKey returns a new WireGuard key pair.
func GenerateKey() (private, public string, err error) {
	k, err := wgtypes.GeneratePrivateKey()
	return k.String(), k.PublicKey().String(), err
}

// overruns counts packets that a card has lost because it or its queue was full. Drivers use
// different counters for them. igb and igc count those of the card in two: what is missed is
// part of the other one. For a bond of such a card and one that only uses the counter of missed
// packets, this is too low; the members are right.
func overruns(s *netlink.LinkStatistics) uint64 {
	return s.RxOverErrors + max(s.RxFifoErrors, s.RxMissedErrors)
}
