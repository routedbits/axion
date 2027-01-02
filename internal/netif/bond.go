package netif

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// Bonding is how the cables of a bond work together.
type Bonding struct {
	LACP bool `json:"lacp"` // ask the other side (802.3ad)
	Fast bool `json:"fast"` // every second instead of every 30
	// Passive waits until the other side asks.
	Passive bool `json:"passive"`
}

// BondState is the state of a bond as a whole.
type BondState struct {
	Bonding
	Minimum int `json:"minimum_members"`
	// Partner is the MAC address of the other side, if it answers with LACP.
	Partner string `json:"partner,omitempty"`
}

// Member is the state of a card in a bond.
type Member struct {
	Bond string `json:"bond"`
	// Active means that it carries traffic.
	Active bool `json:"active"`
	// Answered means that the other side speaks LACP.
	Answered bool   `json:"answered"`
	Failures uint32 `json:"failures"` // how often its link was lost
}

const (
	// miimon is how often the kernel looks for lost links, in milliseconds.
	miimon = 100
	// These are missing in the library.
	lacpActive = 29 // IFLA_BOND_AD_LACP_ACTIVE
	lacpStrict = 34 // IFLA_BOND_LACP_STRICT

	portDefaulted = 1 << 6 // state of a port: nothing was heard from the other side
)

// CreateBond implements Backend.
func (k Kernel) CreateBond(name string, b Bonding) error {
	a := netlink.NewLinkAttrs()
	a.Name = name
	l := netlink.NewLinkBond(a)
	l.Mode, l.Miimon = netlink.BOND_MODE_BALANCE_XOR, miimon
	// By address and port, so that packets of a connection stay in order.
	l.XmitHashPolicy = netlink.BOND_XMIT_HASH_POLICY_LAYER3_4
	if b.LACP {
		l.Mode, l.LacpRate = netlink.BOND_MODE_802_3AD, netlink.BOND_LACP_RATE_SLOW
		if b.Fast {
			l.LacpRate = netlink.BOND_LACP_RATE_FAST
		}
	}
	if err := netlink.LinkAdd(l); errors.Is(err, unix.EOPNOTSUPP) {
		return fmt.Errorf("the kernel has no support for bonds, module bonding: %w", err)
	} else if err != nil {
		return err
	}
	if !b.LACP {
		return nil
	}
	err := withLink(name, func(l netlink.Link) error {
		// Otherwise, the kernel uses one of the members if nobody answers on any of them.
		// Older kernels, which containers may have, ignore it.
		if err := setBond(l, lacpStrict, []byte{1}); err != nil || !b.Passive {
			return err
		}
		if err := setBond(l, lacpActive, []byte{0}); err != nil {
			return err
		}
		if !isPassive(name) {
			return errors.New("the kernel is too old for lacp-passive")
		}
		return nil
	})
	if err != nil {
		return errors.Join(err, k.Delete(name)) // nobody else would
	}
	return nil
}

// bonding reads what the library does not.
func bonding(bond, option string) string {
	return readLine(filepath.Join(sysfs, "class/net", bond, "bonding", option))
}

func isPassive(bond string) bool { return strings.HasPrefix(bonding(bond, "lacp_active"), "off") }

// SetMinimum implements Backend.
func (Kernel) SetMinimum(name string, members int) error {
	return withLink(name, func(l netlink.Link) error {
		return setBond(l, nl.IFLA_BOND_MIN_LINKS, nl.Uint32Attr(uint32(members)))
	})
}

func setBond(l netlink.Link, option int, value []byte) error {
	req := nl.NewNetlinkRequest(unix.RTM_NEWLINK, unix.NLM_F_ACK)
	msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
	msg.Index = int32(l.Attrs().Index)
	req.AddData(msg)
	info := nl.NewRtAttr(unix.IFLA_LINKINFO, nil)
	info.AddRtAttr(nl.IFLA_INFO_KIND, nl.NonZeroTerminated(Bond))
	info.AddRtAttr(nl.IFLA_INFO_DATA, nil).AddRtAttr(option, value)
	req.AddData(info)
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// Join implements Backend.
func (k Kernel) Join(name, bond string) error {
	// The kernel takes only cards that are down.
	if err := k.SetUp(name, false); err != nil {
		return err
	}
	return withLink(name, func(l netlink.Link) error {
		return withLink(bond, func(b netlink.Link) error { return netlink.LinkSetMaster(l, b) })
	})
}

// Leave implements Backend.
func (Kernel) Leave(name string) error { return withLink(name, netlink.LinkSetNoMaster) }

func bondState(b *netlink.Bond) *BondState {
	s := &BondState{Bonding: Bonding{LACP: b.Mode == netlink.BOND_MODE_802_3AD}, Minimum: max(b.MinLinks, 0)}
	if !s.LACP {
		return s
	}
	s.Fast = b.LacpRate == netlink.BOND_LACP_RATE_FAST
	s.Passive = isPassive(b.Name)
	if mac := bonding(b.Name, "ad_partner_mac"); strings.Trim(mac, "0:") != "" {
		s.Partner = mac
	}
	return s
}

func member(s *netlink.BondSlave, bond string, lacp bool) *Member {
	up := s.MiiStatus == netlink.BondLinkUp
	// The kernel keeps one member ready even if nobody answers.
	answered := lacp && up && s.AdActorOperPortState&portDefaulted == 0
	return &Member{
		Bond: bond, Failures: s.LinkFailureCount,
		Active:   up && s.State == netlink.BondStateActive && (!lacp || answered),
		Answered: answered,
	}
}
