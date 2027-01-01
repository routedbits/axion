package netif

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"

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
}

var neighborStates = map[int]string{
	netlink.NUD_INCOMPLETE: "incomplete", netlink.NUD_REACHABLE: "reachable", netlink.NUD_STALE: "stale", netlink.NUD_DELAY: "delay",
	netlink.NUD_PROBE: "probe", netlink.NUD_FAILED: "failed", netlink.NUD_PERMANENT: "permanent",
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
		if k := kindOf(l); k != Ethernet && k != L2TP && k != VXLAN && k != Bundle && k != Bridge {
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
			out = append(out, Neighbor{a.Unmap(), n.HardwareAddr.String(), l.Attrs().Name, vrf.FromDevice(names[l.Attrs().MasterIndex]), state, n.Flags&netlink.NTF_ROUTER != 0})
		}
	}
	slices.SortFunc(out, func(a, b Neighbor) int { return a.Address.Compare(b.Address) })
	return out, nil
}
