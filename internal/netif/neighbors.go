package netif

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/vrf"
)

// Neighbor is a host on a connected network, found with ARP or neighbor
// discovery.
type Neighbor struct {
	Address   netip.Addr `json:"address"`
	MAC       string     `json:"mac,omitempty"`
	Interface string     `json:"interface"`
	Instance  string     `json:"instance,omitempty"`
	State     string     `json:"state"`
	Router    bool       `json:"router,omitempty"`

	index int // of the interface
}

var neighborStates = map[int]string{
	netlink.NUD_INCOMPLETE: "incomplete", netlink.NUD_REACHABLE: "reachable", netlink.NUD_STALE: "stale", netlink.NUD_DELAY: "delay",
	netlink.NUD_PROBE: "probe", netlink.NUD_FAILED: "failed", netlink.NUD_PERMANENT: Permanent,
}

// Neighbors lists the hosts that the kernel knows.
func (k Kernel) Neighbors() ([]Neighbor, error) {
	links, err := whole(netlink.LinkList)
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	names := map[int]string{}
	for _, l := range links {
		names[l.Attrs().Index] = l.Attrs().Name
	}
	out := []Neighbor{}
	for _, l := range links {
		if k := kindOf(l); k != Ethernet && k != VLAN && k != L2TP && k != VXLAN && k != Bundle && k != Bridge {
			continue
		}
		list, err := perFamily(func(family int) ([]netlink.Neigh, error) { return netlink.NeighList(l.Attrs().Index, family) })
		if err != nil {
			return nil, fmt.Errorf("list neighbors: %w", err)
		}
		for _, n := range list {
			state, known := neighborStates[n.State]
			a, ok := netip.AddrFromSlice(n.IP)
			if !known || !ok || a.IsMulticast() {
				continue
			}
			out = append(out, Neighbor{Address: a.Unmap(), MAC: n.HardwareAddr.String(), Interface: l.Attrs().Name, Instance: vrf.FromDevice(names[l.Attrs().MasterIndex]),
				State: state, Router: n.Flags&netlink.NTF_ROUTER != 0, index: l.Attrs().Index})
		}
	}
	slices.SortFunc(out, func(a, b Neighbor) int { return a.Address.Compare(b.Address) })
	return out, nil
}

// Permanent is the State of entries that the configuration or the system has made.
const Permanent = "permanent"

// NeighborQuery selects neighbors. Without an interface, an address is one in Instance.
type NeighborQuery struct {
	Address   netip.Addr `json:"address,omitzero"`
	Interface string     `json:"interface,omitempty"`
	Instance  string     `json:"instance,omitempty"`
}

// NeighborError tells why there is nothing to clear.
type NeighborError struct {
	Missing bool // what was asked for does not exist, else the question makes no sense
	Text    string
}

func (e NeighborError) Error() string { return e.Text }

// check makes the query complete.
func (q *NeighborQuery) check() error {
	if zone := q.Address.Zone(); zone != "" {
		if q.Interface != "" && q.Interface != zone {
			return NeighborError{Text: fmt.Sprintf("%s is not on %s", q.Address, q.Interface)}
		}
		q.Interface = zone
	}
	q.Address = q.Address.Unmap().WithZone("")
	if !q.Address.IsValid() && q.Interface == "" {
		return NeighborError{Text: "an address or an interface is needed"}
	}
	return nil
}

// ClearNeighbors makes the kernel forget hosts, and returns how many entries there were. It
// asks for them again when it needs them. Permanent ones stay, as nothing would bring them back.
func (k Kernel) ClearNeighbors(q NeighborQuery) (int, error) {
	if err := q.check(); err != nil {
		return 0, err
	}
	if q.Interface != "" {
		if _, err := netlink.LinkByName(q.Interface); err != nil {
			return 0, NeighborError{Missing: true, Text: "there is no interface " + q.Interface}
		}
	}
	all, err := k.Neighbors()
	if err != nil {
		return 0, err
	}
	count, permanent := 0, false
	for _, n := range all {
		if q.Address.IsValid() && n.Address != q.Address || q.Interface != "" && n.Interface != q.Interface ||
			(q.Interface == "" || q.Instance != "") && n.Instance != q.Instance {
			continue
		}
		if n.State == Permanent {
			permanent = true
			continue
		}
		family := netlink.FAMILY_V6
		if n.Address.Is4() {
			family = netlink.FAMILY_V4
		}
		err = netlink.NeighDel(&netlink.Neigh{LinkIndex: n.index, Family: family, IP: n.Address.AsSlice()})
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENODEV) {
			continue // it has just expired, or went with its interface
		}
		if err != nil {
			return count, fmt.Errorf("neighbor %s on %s: %w", n.Address, n.Interface, err)
		}
		count++
	}
	if count == 0 && q.Address.IsValid() {
		if permanent {
			return 0, NeighborError{Text: q.Address.String() + " is permanent"}
		}
		return 0, NeighborError{Missing: true, Text: "there is no neighbor " + q.Address.String()}
	}
	return count, nil
}
