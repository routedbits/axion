package netif

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// Port is the state of a member of a bridge.
type Port struct {
	Bridge string `json:"bridge"`
	// Isolated members do not pass packets to each other.
	Isolated bool `json:"isolated"`
	// Forwarding means that it passes packets.
	Forwarding bool `json:"forwarding"`
}

// The names that bridges have here, unlike those of a container runtime.
var bridgeNames = regexp.MustCompile(`^bridge(0|[1-9][0-9]*)$`)

// These are missing in the library.
const (
	bridgeMaxLearned = 49 // IFLA_BR_FDB_MAX_LEARNED
	portState        = 1  // IFLA_BRPORT_STATE
	portIsolated     = 33 // IFLA_BRPORT_ISOLATED

	stateForwarding = 3
)

// CreateBridge implements Backend.
func (Kernel) CreateBridge(name string) error {
	a := netlink.NewLinkAttrs()
	a.Name = name
	// The kernel would change one of its own with the members.
	a.HardwareAddr = make(net.HardwareAddr, 6)
	_, _ = rand.Read(a.HardwareAddr)
	a.HardwareAddr[0] = a.HardwareAddr[0]&^1 | 2 // one host, not from a manufacturer
	// It would only work with somebody who asks for members, which nobody does here.
	snooping := false
	err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: a, MulticastSnooping: &snooping})
	if errors.Is(err, unix.EOPNOTSUPP) {
		return fmt.Errorf("the kernel has no support for bridges, module bridge: %w", err)
	}
	return err
}

// SetMaxMACs implements Backend.
func (Kernel) SetMaxMACs(name string, n int) error {
	if n < 0 || n > math.MaxInt32 {
		return fmt.Errorf("%d is no limit for addresses", n)
	}
	limit := uint32(n)
	return withLink(name, func(l netlink.Link) error {
		req := nl.NewNetlinkRequest(unix.RTM_NEWLINK, unix.NLM_F_ACK)
		msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
		msg.Index = int32(l.Attrs().Index)
		req.AddData(msg)
		info := nl.NewRtAttr(unix.IFLA_LINKINFO, nil)
		info.AddRtAttr(nl.IFLA_INFO_KIND, nl.NonZeroTerminated(Bridge))
		info.AddRtAttr(nl.IFLA_INFO_DATA, nil).AddRtAttr(bridgeMaxLearned, nl.Uint32Attr(limit))
		req.AddData(info)
		_, err := req.Execute(unix.NETLINK_ROUTE, 0)
		return err
	})
}

// SetBridge implements Backend.
func (Kernel) SetBridge(name, bridge string, isolated bool) error {
	return withLink(name, func(l netlink.Link) error {
		return withLink(bridge, func(b netlink.Link) error {
			if l.Attrs().MasterIndex != b.Attrs().Index {
				if err := netlink.LinkSetMaster(l, b); err != nil {
					return err
				}
			}
			return netlink.LinkSetIsolated(l, isolated)
		})
	})
}

// SetIPv6 implements Backend.
func (Kernel) SetIPv6(name string, on bool) error {
	file, value := filepath.Join("/proc/sys/net/ipv6/conf", name, "disable_ipv6"), "1"
	if on {
		value = "0"
	}
	if have := readLine(file); have == value {
		return nil
	}
	err := os.WriteFile(file, []byte(value), 0o644)
	// As in SetAdvertised.
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.EROFS) {
		return nil
	}
	return err
}

// ports reads the state of the members of our bridges by the index of their interfaces.
func ports(names map[int]string) (map[int]*Port, error) {
	found := false
	for _, n := range names {
		found = found || bridgeNames.MatchString(n)
	}
	if !found {
		return nil, nil
	}
	req := nl.NewNetlinkRequest(unix.RTM_GETLINK, unix.NLM_F_DUMP)
	req.AddData(nl.NewIfInfomsg(unix.AF_BRIDGE))
	messages, err := req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWLINK)
	if err != nil {
		return nil, fmt.Errorf("list members of bridges: %w", err)
	}
	out := map[int]*Port{}
	for _, m := range messages {
		attributes, err := nl.ParseRouteAttr(m[unix.SizeofIfInfomsg:])
		if err != nil {
			return nil, fmt.Errorf("list members of bridges: %w", err)
		}
		p, known := &Port{}, false
		for _, a := range attributes {
			switch a.Attr.Type &^ unix.NLA_F_NESTED {
			case unix.IFLA_MASTER:
				p.Bridge = names[int(nl.NativeEndian().Uint32(a.Value))]
			case unix.IFLA_PROTINFO:
				state, err := nl.ParseRouteAttr(a.Value)
				if err != nil {
					return nil, fmt.Errorf("state of a member: %w", err)
				}
				for _, s := range state {
					switch s.Attr.Type {
					case portState:
						known, p.Forwarding = true, s.Value[0] == stateForwarding
					case portIsolated:
						p.Isolated = s.Value[0] != 0
					}
				}
			}
		}
		// The drivers of some cards add a message of their own, without a state.
		if known && bridgeNames.MatchString(p.Bridge) {
			out[int(nl.DeserializeIfInfomsg(m).Index)] = p
		}
	}
	return out, nil
}
