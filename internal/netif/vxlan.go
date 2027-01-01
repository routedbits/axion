package netif

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/vrf"
)

// VXLAN is the kind of interfaces that are in an ethernet network of several routers.
const VXLAN = "vxlan"

// maxMACs limits the addresses that the kernel learns for an interface, as others decide
// how many there are. Packets to the rest go to all remote ends.
const maxMACs = 8192

// VXLANSegment describes such an interface.
type VXLANSegment struct {
	VNI      uint32     `json:"vni"`
	Local    netip.Addr `json:"local"`
	Port     uint16     `json:"port"`               // at all ends
	Instance string     `json:"instance,omitempty"` // of the packets that carry it
}

// The names that such interfaces have here.
var vxlanNames = regexp.MustCompile(`^vxlan[1-9][0-9]*$`)

// MAC returns an address that stays the same if the interface is created again. Others in
// the network have other ones, as their local address differs.
func (s VXLANSegment) MAC() string { return madeUpMAC(s.Local, s.Instance, s.Port, s.VNI) }

// madeUpMAC makes an address of something that differs at the other end.
func madeUpMAC(from ...any) string {
	h := fnv.New64a()
	_, _ = fmt.Fprint(h, from...)
	mac := net.HardwareAddr(h.Sum(nil)[:6])
	mac[0] = mac[0]&^1 | 2 // of one card, and made up
	return mac.String()
}

// vxlanRemotes are the remote ends by the names of the interfaces. Asking the kernel would
// mean to read all addresses that it has learned.
var vxlanRemotes = struct {
	sync.Mutex
	of map[string][]netip.Addr
}{of: map[string][]netip.Addr{}}

// CreateVXLAN implements Backend.
func (Kernel) CreateVXLAN(name string, s VXLANSegment) error {
	a := netlink.NewLinkAttrs()
	a.Name = name
	// Other devices may leave the checksum out, also over IPv6. What is inside has its own.
	l := &netlink.Vxlan{UDP6ZeroCSumRx: true, LinkAttrs: a, VxlanId: int(s.VNI), SrcAddr: s.Local.AsSlice(), Port: int(s.Port), Learning: true, Limit: maxMACs, TOS: inheritTOS}
	if s.Instance != "" {
		err := withLink(vrf.Device(s.Instance), func(d netlink.Link) error { l.VtepDevIndex = d.Attrs().Index; return nil })
		if err != nil {
			return fmt.Errorf("routing instance %s: %w", s.Instance, err)
		}
	}
	err := netlink.LinkAdd(l)
	if errors.Is(err, unix.EOPNOTSUPP) {
		return fmt.Errorf("the kernel has no support for VXLAN, module vxlan: %w", err)
	}
	return err
}

// everywhere is the address of the entries for packets that go to all ends.
var everywhere = make(net.HardwareAddr, 6)

// SetRemotes implements Backend.
func (Kernel) SetRemotes(name string, remotes []netip.Addr) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	entries, err := netlink.NeighList(l.Attrs().Index, unix.AF_BRIDGE)
	if err != nil {
		return fmt.Errorf("list remote ends: %w", err)
	}
	var errs []error
	have := map[netip.Addr]bool{}
	for _, e := range entries {
		to, ok := netip.AddrFromSlice(e.IP)
		if to = to.Unmap(); !ok || e.LinkIndex != l.Attrs().Index {
			continue
		}
		if slices.Contains(remotes, to) {
			have[to] = have[to] || bytes.Equal(e.HardwareAddr, everywhere)
			continue
		}
		// Also what was learned from an end that is gone.
		if err := netlink.NeighDel(&e); err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, fmt.Errorf("remove remote end %s: %w", to, err))
		}
	}
	for _, r := range remotes {
		if have[r] {
			continue
		}
		e := &netlink.Neigh{LinkIndex: l.Attrs().Index, Family: unix.AF_BRIDGE, State: netlink.NUD_PERMANENT | netlink.NUD_NOARP, Flags: netlink.NTF_SELF, IP: r.AsSlice(), HardwareAddr: everywhere}
		if err := netlink.NeighAppend(e); err != nil {
			errs = append(errs, fmt.Errorf("remote end %s: %w", r, err))
		}
	}
	vxlanRemotes.Lock()
	vxlanRemotes.of[name] = slices.Clone(remotes)
	vxlanRemotes.Unlock()
	return errors.Join(errs...)
}

// segment returns what the kernel knows about a VXLAN interface, and its remote ends.
func segment(l *netlink.Vxlan, names map[int]string) (*VXLANSegment, []netip.Addr) {
	s := &VXLANSegment{VNI: uint32(l.VxlanId), Port: uint16(l.Port), Instance: vrf.FromDevice(names[l.VtepDevIndex])}
	if a, ok := netip.AddrFromSlice(l.SrcAddr); ok {
		s.Local = a.Unmap()
	}
	vxlanRemotes.Lock()
	defer vxlanRemotes.Unlock()
	return s, slices.Clone(vxlanRemotes.of[l.Name])
}

// LearnedMAC is a host in an ethernet network of several routers.
type LearnedMAC struct {
	MAC       string     `json:"mac"`
	Interface string     `json:"interface"`
	Remote    netip.Addr `json:"remote"` // the end that the host is behind
}

// MACs lists the hosts that the kernel has learned.
func (k Kernel) MACs() ([]LearnedMAC, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	out := []LearnedMAC{}
	for _, l := range links {
		if kindOf(l) != VXLAN || !vxlanNames.MatchString(l.Attrs().Name) {
			continue
		}
		list, err := netlink.NeighList(l.Attrs().Index, unix.AF_BRIDGE)
		if err != nil {
			return nil, fmt.Errorf("list MAC addresses: %w", err)
		}
		for _, n := range list {
			if a, ok := netip.AddrFromSlice(n.IP); ok && !bytes.Equal(n.HardwareAddr, everywhere) {
				out = append(out, LearnedMAC{n.HardwareAddr.String(), l.Attrs().Name, a.Unmap()})
			}
		}
	}
	slices.SortFunc(out, func(a, b LearnedMAC) int {
		return cmp.Or(cmp.Compare(a.Interface, b.Interface), cmp.Compare(a.MAC, b.MAC))
	})
	return out, nil
}
