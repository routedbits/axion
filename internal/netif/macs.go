package netif

import (
	"bytes"
	"cmp"
	"fmt"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// LearnedMAC is a host in an ethernet network that this router is a part of.
type LearnedMAC struct {
	MAC       string `json:"mac"`
	Interface string `json:"interface"`
	// Bridge is set if the interface is a member of one.
	Bridge string `json:"bridge,omitempty"`
	// Remote is the end of a VXLAN that the host is behind.
	Remote netip.Addr `json:"remote,omitzero"`
}

// MACs lists the hosts that the kernel has learned.
func (k Kernel) MACs() ([]LearnedMAC, error) {
	links, err := whole(netlink.LinkList)
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	names, ours := map[int]string{}, false
	for _, l := range links {
		n := l.Attrs().Name
		names[l.Attrs().Index] = n
		ours = ours || vxlanNames.MatchString(n) || bridgeNames.MatchString(n)
	}
	out := []LearnedMAC{}
	if !ours {
		return out, nil
	}
	list, err := whole(func() ([]netlink.Neigh, error) { return netlink.NeighList(0, unix.AF_BRIDGE) })
	if err != nil {
		return nil, fmt.Errorf("list MAC addresses: %w", err)
	}
	type host struct{ mac, name string }
	at := map[host]int{}
	for _, n := range list {
		x := LearnedMAC{MAC: n.HardwareAddr.String(), Interface: names[n.LinkIndex]}
		end, far := netip.AddrFromSlice(n.IP)
		switch {
		case far && vxlanNames.MatchString(x.Interface) && !bytes.Equal(n.HardwareAddr, everywhere):
			x.Remote = end.Unmap()
		case !far && n.State&netlink.NUD_PERMANENT == 0 && bridgeNames.MatchString(names[n.MasterIndex]):
			x.Bridge = names[n.MasterIndex]
		default:
			continue
		}
		// A VXLAN in a bridge has learned a host as well as the bridge.
		if i, known := at[host{x.MAC, x.Interface}]; known {
			out[i].Bridge = cmp.Or(out[i].Bridge, x.Bridge)
			if x.Remote.IsValid() {
				out[i].Remote = x.Remote
			}
			continue
		}
		at[host{x.MAC, x.Interface}] = len(out)
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b LearnedMAC) int {
		return cmp.Or(compareNames(a.Interface, b.Interface), cmp.Compare(a.MAC, b.MAC))
	})
	return out, nil
}
