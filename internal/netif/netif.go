// Package netif manages network interfaces through netlink.
package netif

import (
	"net/netip"
	"strconv"
	"time"
)

// Kinds of interfaces.
const (
	Ethernet  = "ethernet"
	Dummy     = "dummy"
	WireGuard = "wireguard"
	// VLAN is a part of a network card.
	VLAN = "vlan"
	// VRF is the device of a routing instance.
	VRF = "vrf"
	// Bond is several cards that work as one.
	Bond = "bond"
	// Bridge connects interfaces on layer 2.
	Bridge = "bridge"
	// NAT64 is one of the two interfaces between IPv6 and IPv4, see SetTranslation.
	NAT64 = "nat64"
)

// Link is the state of an interface.
type Link struct {
	Name string `json:"name"`
	// Index is the number that the kernel gives to it, until it is removed.
	Index     int            `json:"index"`
	Kind      string         `json:"kind"`
	Up        bool           `json:"up"`      // administratively enabled
	Carrier   bool           `json:"carrier"` // able to pass traffic
	MTU       int            `json:"mtu"`
	MAC       string         `json:"mac,omitempty"`
	Addresses []netip.Prefix `json:"addresses"`
	// Dynamic are the addresses with a limited lifetime, from DHCP or router
	// advertisements.
	Dynamic []netip.Prefix `json:"dynamic_addresses,omitempty"`
	// Assigned are the link-local IPv6 addresses that this router was told to add. The
	// others are from the kernel.
	Assigned []netip.Prefix `json:"-"`
	// Instance is the routing instance, empty for the default one.
	Instance string        `json:"instance,omitempty"`
	VLAN     *VLANTag      `json:"vlan,omitempty"`
	Tunnel   *Carrier      `json:"tunnel,omitempty"` // GRE and IPIP
	L2TP     *L2TPSession  `json:"l2tp,omitempty"`
	VXLAN    *VXLANSegment `json:"vxlan,omitempty"`
	Remotes  []netip.Addr  `json:"remotes,omitempty"` // the other ends of VXLAN
	// Bond is set for bonds, and Member for the cards in one.
	Bond   *BondState `json:"bond,omitempty"`
	Member *Member    `json:"member,omitempty"`
	// Port is set for the members of a bridge.
	Port *Port `json:"port,omitempty"`
	Counters
	Shaping  *Shaping  `json:"shaping,omitempty"`  // if the rate is limited
	Hardware *Hardware `json:"hardware,omitempty"` // network cards only
	// CarrierChanges counts how often the link went up or down.
	CarrierChanges int `json:"carrier_changes"`
	// Set by Monitor.
	LastChange time.Time `json:"last_change,omitzero"` // of the carrier, if seen
	Rates      *Rates    `json:"rates,omitempty"`
}

// VLANTag says which packets of another interface belong to a VLAN.
type VLANTag struct {
	Parent   string `json:"parent"`
	ID       int    `json:"id"`
	Protocol string `json:"protocol"` // Dot1Q or Dot1AD
	// Outer is the tag around this one, if there are two. A Backend does not
	// set it: for the kernel, the parent is then the device of the outer tag.
	Outer *OuterTag `json:"outer,omitempty"`
}

// OuterTag is the first of two tags (QinQ).
type OuterTag struct {
	ID       int    `json:"id"`
	Protocol string `json:"protocol"`
}

// Kinds of tags.
const (
	Dot1Q  = "802.1q"
	Dot1AD = "802.1ad" // the outer one of two, for providers
)

// OuterDevice returns the name of the device for the outer one of two tags,
// such as eth0.s200. All interfaces with this outer tag share it.
func OuterDevice(card string, tag OuterTag) string {
	kind := "q"
	if tag.Protocol == Dot1AD {
		kind = "s"
	}
	return card + "." + kind + strconv.Itoa(tag.ID)
}

func isOuterDevice(l Link) bool {
	return l.VLAN != nil && l.Name == OuterDevice(l.VLAN.Parent, OuterTag{l.VLAN.ID, l.VLAN.Protocol})
}

// present shows VLANs as they are configured: with both of their tags, and
// without the devices for the outer ones.
func present(links []Link) (out []Link) {
	outer := map[string]VLANTag{}
	for _, l := range links {
		if isOuterDevice(l) {
			outer[l.Name] = *l.VLAN
		}
	}
	for _, l := range links {
		if isOuterDevice(l) {
			continue
		}
		if l.VLAN != nil {
			if o, ok := outer[l.VLAN.Parent]; ok {
				l.VLAN = &VLANTag{Parent: o.Parent, ID: l.VLAN.ID, Protocol: l.VLAN.Protocol, Outer: &OuterTag{o.ID, o.Protocol}}
			}
		}
		out = append(out, l)
	}
	return out
}

// Counters count since the interface exists.
type Counters struct {
	RxBytes    uint64 `json:"rx_bytes"`
	TxBytes    uint64 `json:"tx_bytes"`
	RxPackets  uint64 `json:"rx_packets"`
	TxPackets  uint64 `json:"tx_packets"`
	RxErrors   uint64 `json:"rx_errors"` // includes the kinds below
	TxErrors   uint64 `json:"tx_errors"`
	RxDropped  uint64 `json:"rx_dropped"`
	TxDropped  uint64 `json:"tx_dropped"`
	Multicast  uint64 `json:"rx_multicast"`
	RxCRC      uint64 `json:"rx_crc_errors"`
	RxFrame    uint64 `json:"rx_frame_errors"`
	RxLength   uint64 `json:"rx_length_errors"`
	RxOverrun  uint64 `json:"rx_overruns"` // the card or its queue was full
	TxCarrier  uint64 `json:"tx_carrier_errors"`
	TxAborted  uint64 `json:"tx_aborted_errors"`
	TxOverrun  uint64 `json:"tx_overruns"`
	Collisions uint64 `json:"collisions"`
}

// Hardware describes a network card.
type Hardware struct {
	Slot         string `json:"slot"`
	Driver       string `json:"driver,omitempty"`
	PermanentMAC string `json:"permanent_mac,omitempty"`
	LinkMode
}

// LinkMode is how a card talks to the other end of the cable. Virtual cards
// often do not know.
type LinkMode struct {
	Speed   int    `json:"speed_mbps,omitempty"` // 0 if unknown
	Duplex  string `json:"duplex,omitempty"`     // "full", "half" or unknown
	Autoneg bool   `json:"autoneg"`
}

// Rates are averages over the last seconds.
type Rates struct {
	Seconds   float64 `json:"seconds"` // the period
	RxBits    float64 `json:"rx_bits_per_second"`
	TxBits    float64 `json:"tx_bits_per_second"`
	RxPackets float64 `json:"rx_packets_per_second"`
	TxPackets float64 `json:"tx_packets_per_second"`
}

// Tunnel is the desired configuration of a WireGuard interface.
type Tunnel struct {
	PrivateKey string
	ListenPort int // 0 picks a free port
	// Mark is on the packets that it sends, 0 for none.
	Mark  uint32
	Peers []Peer
}

// Peer is the desired configuration of a WireGuard peer.
type Peer struct {
	PublicKey    string
	PresharedKey string         // optional
	Endpoint     netip.AddrPort // optional
	AllowedIPs   []netip.Prefix
	Keepalive    time.Duration
}

// TunnelStatus is the state of a WireGuard interface.
type TunnelStatus struct {
	Name       string `json:"name"`
	PublicKey  string `json:"public_key"`
	ListenPort int    `json:"listen_port"`
	Up         bool   `json:"up"`
	// Instance and Sources belong to the encrypted packets.
	Instance string         `json:"instance,omitempty"`
	Sources  []TunnelSource `json:"sources,omitempty"`
	Peers    []PeerStatus   `json:"peers"`
}

// TunnelSource is a configured source address.
type TunnelSource struct {
	Address netip.Addr `json:"address"`
	Missing bool       `json:"missing,omitempty"` // no interface of the instance has it
}

// PeerStatus is the state of a WireGuard peer.
type PeerStatus struct {
	PublicKey     string         `json:"public_key"`
	Endpoint      string         `json:"endpoint,omitempty"`
	AllowedIPs    []netip.Prefix `json:"allowed_ips"`
	LastHandshake time.Time      `json:"last_handshake"`
	RxBytes       int64          `json:"rx_bytes"`
	TxBytes       int64          `json:"tx_bytes"`
}

// Backend is the part of the kernel that the interfaces feature needs.
type Backend interface {
	Links() ([]Link, error)
	Create(name, kind string) error
	// CreateVLAN creates an interface for a VLAN; the parent must exist.
	CreateVLAN(name string, tag VLANTag) error
	// CreateCarrier creates a GRE or IPIP tunnel; its instance must exist.
	CreateCarrier(name, kind string, c Carrier) error
	// CreateL2TP creates an interface for a session of L2TPv3. It exists as long as this
	// process.
	CreateL2TP(name string, s L2TPSession) error
	// CreateVXLAN creates an interface without remote ends; its instance must exist.
	CreateVXLAN(name string, s VXLANSegment) error
	SetRemotes(name string, remotes []netip.Addr) error
	Delete(name string) error
	// CreateBond creates an interface for several cards, which have to Join.
	CreateBond(name string, b Bonding) error
	// SetMinimum sets how many members have to work.
	SetMinimum(name string, members int) error
	// Join makes a card a part of a bond, which changes its MAC address and MTU.
	Join(name, bond string) error
	// Leave takes a card out of its bond and brings it back to what it was.
	Leave(name string) error
	CreateBridge(name string) error
	// SetMaxMACs limits how many addresses a bridge learns.
	SetMaxMACs(name string, n int) error
	// SetBridge makes an interface a member of a bridge, and of nothing else. SetInstance
	// takes it out again.
	SetBridge(name, bridge string, isolated bool) error
	// SetIPv6 turns IPv6 on or off. Without it, an interface has no addresses of its own.
	SetIPv6(name string, on bool) error
	// CreateInstance creates the device of a routing instance.
	CreateInstance(name string) error
	// SetInstance moves an interface to a routing instance.
	SetInstance(name, instance string) error
	// SetAdvertised makes an interface take routes and addresses from IPv6
	// router advertisements, or not.
	SetAdvertised(name string, routes, addresses bool) error
	SetMTU(name string, mtu int) error
	SetUp(name string, up bool) error
	// SetShaping limits what an interface sends, in bits per second. Zero
	// removes the limit.
	SetShaping(name string, rate uint64) error
	SetMAC(name, mac string) error
	// SetLinkMode sets speed and duplex, or negotiates them if Autoneg is set.
	SetLinkMode(name string, m LinkMode) error
	AddAddress(name string, a netip.Prefix) error
	DelAddress(name string, a netip.Prefix) error
	SetTunnel(name string, t Tunnel) error
	// RouteMarks makes packets with a mark use the routing instance that
	// belongs to it. With prune, other marks lose theirs.
	RouteMarks(instances map[uint32]string, prune bool) error
	// ReceiveFromInstances lets UDP sockets that belong to no instance, such as
	// those of tunnels, receive packets from all of them.
	ReceiveFromInstances(on bool) error
	Tunnels() ([]TunnelStatus, error)
	Neighbors() ([]Neighbor, error)
	ClearNeighbors(q NeighborQuery) (int, error)
	MACs() ([]LearnedMAC, error)
	// SetOffloads changes what a network card does by itself. Whatever is not
	// set returns to what it was before the first change.
	SetOffloads(name string, o Offloads) error
	// Offloading returns the state of it, for all cards without a name.
	Offloading(name string) ([]Offloading, error)
}

// Connected returns the interface that a neighbor is directly connected to, or nil if there is
// none. The neighbor is an address, with an interface if it is link-local.
func Connected(links []Link, instance, neighbor string) (found *Link) {
	a, err := netip.ParseAddr(neighbor)
	if err != nil {
		return nil
	}
	longest := -1
	for n, l := range links {
		if l.Instance != instance {
			continue
		}
		if a.Zone() != "" {
			if l.Name == a.Zone() {
				return &links[n]
			}
			continue
		}
		for _, p := range l.Addresses { // as the kernel does, the smallest network wins
			if p.Contains(a) && p.Bits() > longest {
				found, longest = &links[n], p.Bits()
			}
		}
	}
	return found
}
