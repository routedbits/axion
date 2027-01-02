// Package interfaces configures ethernet, dummy and WireGuard interfaces.
package interfaces

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/dhcp"
	"github.com/routedbits/axion/internal/dns"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/vrf"
)

// Feature implements engine.Feature.
type Feature struct {
	Net netif.Backend
	// Shared, if not nil, means that somebody else manages network cards as
	// well, such as a container runtime. Cards that are not configured are
	// then left alone, except those in the map: the feature notes there which
	// ones it configured before.
	Shared map[string]bool
	// SetDHCP selects the interfaces that use DHCP.
	SetDHCP func([]dhcp.Client) error
	// StopDHCP, if set, stops the clients of some interfaces until SetDHCP.
	StopDHCP func(match func(name string) bool) error
}

// Name implements engine.Feature.
func (Feature) Name() string { return "interfaces" }

// Linux has room for 15 characters in the name of an interface.
const (
	number = `(0|[1-9][0-9]{0,3})` // leaves room for a unit
	// The kernel makes a gre0 of its own.
	virtual = `dum(0|[1-9][0-9]{0,11})|wg(0|[1-9][0-9]{0,12})|gre[1-9][0-9]{0,11}|ipip[1-9][0-9]{0,10}`
	framed  = `((eth|bond|bridge)(0|[1-9][0-9]{0,3})|l2tp[1-9][0-9]{0,3}|vxlan[1-9][0-9]{0,3})` // can have units
)

var (
	entryType = schema.Match("<ethN|bondN|bridgeN|l2tpN|vxlanN|dumN|wgN|greN|ipipN>", framed+`|`+virtual)
	// NameType accepts the names of interfaces, those of units included.
	NameType = schema.Pointing(schema.Match("<ethN[.UNIT]|bondN[.UNIT]|bridgeN[.UNIT]|l2tpN[.UNIT]|vxlanN[.UNIT]|dumN|wgN|greN|ipipN>", framed+`(\.`+number+`)?|`+virtual), Path,
		func(_ string, path []string) string {
			return nameAt(path)
		})
)

// outerType is a VLAN ID with an optional TPID in front of it.
var outerType = schema.Func("<[0x88a8.]1..4094>", func(s string) (string, error) {
	tpid, id, ok := strings.Cut(s, ".")
	if !ok {
		tpid, id = tpidDot1Q, s
	}
	id, err := vlanID.Parse(id)
	switch {
	case err != nil:
		return "", err
	case strings.EqualFold(tpid, tpidDot1AD):
		return tpidDot1AD + "." + id, nil
	case tpid == tpidDot1Q:
		return id, nil
	}
	return "", fmt.Errorf("%q is not one of the possible TPIDs: %s (802.1q, the default) and %s (802.1ad)", tpid, tpidDot1Q, tpidDot1AD)
})

var vlanID = schema.Uint(1, 4094)

const (
	tpidDot1Q  = "0x8100"
	tpidDot1AD = "0x88a8"
)

// Interface is an interface with its part of the configuration.
type Interface struct {
	Name         string
	*config.Node              // nil for the device of an outer tag
	card         *config.Node // what a unit is a part of
	tag          netif.VLANTag
	root         *config.Node // of everything
}

// label is how the configuration names it.
func (i Interface) label() string {
	if i.card != nil {
		return i.card.Key + " unit " + i.Key
	}
	return i.Name
}

// Disabled tells whether it is switched off, by itself or with its card.
func (i Interface) Disabled() bool { return i.Has("disable") || i.card.Has("disable") }

// List returns all configured interfaces, and behind each card its units,
// which are named such as eth0.100.
func List(c *config.Node) (out []Interface) {
	for _, i := range devices(c) {
		if i.Node != nil {
			out = append(out, i)
		}
	}
	return out
}

// Path is where an interface or unit is in the configuration.
func Path(name string) []string {
	card, unit, ok := strings.Cut(name, ".")
	if ok {
		return []string{"interfaces", card, "unit", unit}
	}
	return []string{"interfaces", card}
}

// nameAt is the opposite of Path.
func nameAt(path []string) string {
	return strings.Join(slices.DeleteFunc(slices.Clone(path[1:]), func(s string) bool { return s == "unit" }), ".")
}

// Find returns the configuration of an interface or unit, or nil.
func Find(c *config.Node, name string) *config.Node {
	card, unit, ok := strings.Cut(name, ".")
	n := c.Entry("interfaces", card)
	if ok {
		return n.Entry("unit", unit)
	}
	return n
}

// devices is List with cards that are only mentioned as the member of a bridge, and with the
// devices that the kernel needs for the outer one of two tags. Whatever is part of another one comes after it.
func devices(c *config.Node) (out []Interface) {
	for _, card := range c.Entries("interfaces") {
		out = append(out, Interface{Name: card.Key, Node: card, root: c})
		for _, m := range keys(card.Get("bridge").Entries("member")) {
			if kindOf(m) == netif.Ethernet && c.Entry("interfaces", m) == nil {
				out = append(out, Interface{Name: m, root: c})
			}
		}
		if !hasUnits(card.Key) {
			continue
		}
		outer := map[string]bool{}
		for _, u := range card.Entries("unit") {
			i := Interface{Name: card.Key + "." + u.Key, Node: u, card: card, root: c, tag: netif.VLANTag{Parent: card.Key, ID: u.Int("vlan-id", 0), Protocol: netif.Dot1Q}}
			if tags := u.Get("vlan-tags"); tags != nil {
				o := outerTag(tags)
				i.tag.ID, i.tag.Protocol = o.ID, o.Protocol
				if tags.Has("inner") {
					name := netif.OuterDevice(card.Key, o)
					if !outer[name] {
						out = append(out, Interface{Name: name, card: card, tag: i.tag})
						outer[name] = true
					}
					i.tag = netif.VLANTag{Parent: name, ID: tags.Int("inner", 0), Protocol: netif.Dot1Q}
				}
			}
			out = append(out, i)
		}
	}
	return out
}

// hasUnits tells whether an interface can have VLANs.
func hasUnits(name string) bool {
	k := kindOf(name)
	return k == netif.Ethernet || k == netif.Bundle || k == netif.Bridge || framedMTU(Interface{Name: name}) > 0
}

// HasHosts tells whether an interface is an ethernet network: a card, a bundle, a bridge, an L2TP session, a
// VXLAN, or a unit of them.
func HasHosts(name string) bool { return hasUnits(name) || kindOf(name) == netif.VLAN }

// onL2TP is 1 for L2TP sessions and their units.
func onL2TP(name string) int {
	if strings.HasPrefix(name, netif.L2TP) {
		return 1
	}
	return 0
}

// OuterDevices lists the devices that only exist to carry units with two tags.
func OuterDevices(c *config.Node) (out []string) {
	for _, i := range devices(c) {
		if i.Node == nil {
			out = append(out, i.Name)
		}
	}
	return out
}

func outerTag(tags *config.Node) netif.OuterTag {
	id, tagged := strings.CutPrefix(tags.Str("outer"), tpidDot1AD+".")
	n, _ := strconv.Atoi(id) // valid by its type
	if tagged {
		return netif.OuterTag{ID: n, Protocol: netif.Dot1AD}
	}
	return netif.OuterTag{ID: n, Protocol: netif.Dot1Q}
}

// speeds in Mbit/s.
var speeds = []struct {
	name string
	mbps int
}{
	{"10m", 10}, {"100m", 100}, {"1g", 1000}, {"2.5g", 2500}, {"5g", 5000}, {"10g", 10000},
	{"25g", 25000}, {"40g", 40000}, {"50g", 50000}, {"100g", 100000},
}

func speedNames() (names []string) {
	for _, s := range speeds {
		names = append(names, s.name)
	}
	return names
}

func mbps(name string) int {
	for _, s := range speeds {
		if s.name == name {
			return s.mbps
		}
	}
	return 0
}

var macType = schema.Func("<xx:xx:xx:xx:xx:xx>", func(s string) (string, error) {
	mac, err := net.ParseMAC(s)
	if err != nil || len(mac) != 6 {
		return "", fmt.Errorf("%q is not a MAC address", s)
	}
	if mac[0]&1 != 0 || slices.Max(mac) == 0 {
		return "", fmt.Errorf("%s is not the address of a single card", mac)
	}
	return mac.String(), nil
})

func kindOf(name string) string {
	switch {
	case strings.HasPrefix(name, "wg"):
		return netif.WireGuard
	case strings.HasPrefix(name, "dum"):
		return netif.Dummy
	case strings.HasPrefix(name, "gre"):
		return netif.GRE
	case strings.HasPrefix(name, "ipip"):
		return netif.IPIP
	case strings.Contains(name, "."):
		return netif.VLAN
	case strings.HasPrefix(name, "l2tp"):
		return netif.L2TP
	case strings.HasPrefix(name, "vxlan"):
		return netif.VXLAN
	case strings.HasPrefix(name, "bond"):
		return netif.Bundle
	case strings.HasPrefix(name, netif.Bridge):
		return netif.Bridge
	}
	return netif.Ethernet
}

// Schema implements engine.Feature.
func (Feature) Schema() []*schema.Node {
	description := &schema.Node{Name: "description", Help: "Free text", Kind: schema.Leaf, Type: schema.Text}
	disable := &schema.Node{Name: "disable", Help: "Keep the interface down", Kind: schema.Flag}
	mtu := &schema.Node{Name: "mtu", Help: "Maximum packet size in bytes, without VLAN tags", Kind: schema.Leaf, Type: schema.Uint(576, 9216)}
	shaping := &schema.Node{Name: "shaping-rate", Help: "Limit of what is sent, shared fairly between flows (not dumN)", Kind: schema.Leaf, Type: schema.Bandwidth}
	family := &schema.Node{
		Name: "family", Help: "Protocol family", Kind: schema.List, Type: schema.Enum("inet", "inet6"),
		Children: []*schema.Node{
			{Name: "address", Help: "Interface address", Kind: schema.List, Type: schema.InterfaceAddress},
			{Name: "dhcp", Help: "Get an address, and with inet also routes, from a DHCP server (ethN, bondN, bridgeN, l2tpN, vxlanN and their units only)", Kind: schema.Flag},
			{Name: "autoconf", Help: "Get an address and a route from router advertisements (ethN, bondN, bridgeN, l2tpN, vxlanN and their units, inet6 only)", Kind: schema.Flag},
		},
	}
	return []*schema.Node{{
		Name: "interfaces", Help: "Network interfaces", Kind: schema.List, Grouped: true, Type: entryType,
		Children: []*schema.Node{
			description,
			disable,
			mtu,
			shaping,
			{Name: "mac-address", Help: "MAC address instead of the one of the card (ethN, bondN, bridgeN, l2tpN and vxlanN only)", Kind: schema.Leaf, Type: macType},
			{Name: "speed", Help: "Fixed speed instead of negotiation (ethN only)", Kind: schema.Leaf, Type: schema.Enum(speedNames()...)},
			{Name: "duplex", Help: "Duplex mode for a fixed speed", Kind: schema.Leaf, Type: schema.Enum("full", "half")},
			{Name: "offload", Help: "What the network card does for the processors, if its defaults do not fit (ethN only)", Children: []*schema.Node{
				{Name: "no-receive-checksum", Help: "Check the checksums of received packets with the processor", Kind: schema.Flag},
				{Name: "no-transmit-checksum", Help: "Calculate the checksums of sent packets with the processor", Kind: schema.Flag},
				{Name: "no-receive-merge", Help: "Do not join received packets of a connection (GRO, LRO)", Kind: schema.Flag},
				{Name: "no-transmit-segmentation", Help: "Do not split large packets on sending (TSO, GSO)", Kind: schema.Flag},
				{Name: "queues", Help: "Number of queues, which different processors serve (default: that of the driver)", Kind: schema.Leaf, Type: schema.Uint(1, 1024)},
				{Name: "ring-size", Help: "Packets that wait in each queue of the card, for some cards only powers of two (default: that of the driver)", Kind: schema.Leaf, Type: schema.Uint(16, 65536)},
			}},
			family,
			{Name: "unit", Help: "Packets with a VLAN tag, as an interface of its own named ethN.UNIT (ethN, bondN, bridgeN, l2tpN and vxlanN only)", Kind: schema.List, Type: schema.Uint(0, 9999), Children: []*schema.Node{
				description,
				disable,
				{Name: "vlan-id", Help: "VLAN ID, for one tag", Kind: schema.Leaf, Type: vlanID},
				{Name: "vlan-tags", Help: "Two tags (QinQ), or one with another TPID", Children: []*schema.Node{
					{Name: "outer", Help: "VLAN ID of the first tag; carriers often want TPID 0x88a8 (802.1ad) in front of it", Kind: schema.Leaf, Type: outerType, Required: true},
					{Name: "inner", Help: "VLAN ID of the second tag", Kind: schema.Leaf, Type: vlanID},
				}},
				mtu,
				shaping,
				family,
			}},
			bundleNode(),
			bridgeNode(),
			{Name: "wireguard", Help: "WireGuard tunnel (wgN only)", Children: append([]*schema.Node{
				{Name: "private-key", Help: "Private key of this router", Kind: schema.Leaf, Type: schema.Key32, Secret: true, Required: true},
				{Name: "listen-port", Help: "UDP port", Kind: schema.Leaf, Type: schema.Uint(1, 65535)},
				{Name: "peer", Help: "Remote end", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
					{Name: "public-key", Help: "Public key of the peer", Kind: schema.Leaf, Type: schema.Key32, Required: true},
					{Name: "preshared-key", Help: "Additional symmetric key", Kind: schema.Leaf, Type: schema.Key32, Secret: true},
					{Name: "endpoint", Help: "Where to reach the peer", Kind: schema.Leaf, Type: schema.Endpoint},
					{Name: "allowed-ips", Help: "Prefixes routed to and accepted from the peer", Kind: schema.LeafList, Type: schema.Prefix},
					{Name: "persistent-keepalive", Help: "Seconds between keepalives", Kind: schema.Leaf, Type: schema.Uint(1, 65535)},
				}},
			}, outerSchema("encrypted packets")...)},
			carrierSchema(),
			l2tpSchema(),
			vxlanSchema(),
		},
	}}
}

// Validate implements engine.Feature.
func (Feature) Validate(c *config.Node) []error {
	var errs []error
	// The same addresses may exist in several instances.
	type place struct {
		instance string
		address  netip.Addr
	}
	owner := map[place]string{}
	errs = append(errs, validateMembers(c)...)
	for _, i := range List(c) {
		fail := func(format string, a ...any) {
			errs = append(errs, fmt.Errorf("interfaces "+i.label()+": "+format, a...))
		}
		for _, f := range i.Entries("family") {
			for _, e := range f.Entries("address") {
				p := netip.MustParsePrefix(e.Key)
				a := p.Addr()
				if a.Is4() != (f.Key == "inet") {
					fail("address %s does not belong in family %s", p, f.Key)
				}
				if a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() {
					fail("address %s cannot be assigned to an interface", p)
				}
				here := place{vrf.Of(c, i.Name), a}
				if a.IsLinkLocalUnicast() && a.Is6() { // unique per link only
					here.address = a.WithZone(i.Name)
				}
				if o, used := owner[here]; used {
					fail("address %s is already used on %s", a, o)
				}
				owner[here] = i.Name
			}
			if !HasHosts(i.Name) && (f.Has("dhcp") || f.Has("autoconf")) {
				fail("dhcp and autoconf are only possible on ethN, bondN, bridgeN, l2tpN and vxlanN interfaces and their units")
			}
			if f.Key == "inet" && f.Has("autoconf") {
				fail("autoconf is only possible for family inet6, use dhcp")
			}
			if f.Key == "inet6" && len(f.Children) > 0 && mtuOf(i) < 1280 {
				fail("IPv6 needs an mtu of at least 1280")
			}
		}
		if kindOf(i.Name) != netif.Ethernet {
			if i.Has("mac-address") && framedMTU(i) == 0 && kindOf(i.Name) != netif.Bundle && kindOf(i.Name) != netif.Bridge {
				fail("mac-address is only possible on ethN, bondN, bridgeN, l2tpN and vxlanN interfaces")
			}
			for _, name := range []string{"speed", "duplex", "offload"} {
				if i.Has(name) {
					fail("%s is only possible on ethN interfaces", name)
				}
			}
		}
		if i.card == nil {
			if hasUnits(i.Name) {
				validateTags(i, fail)
			} else if len(i.Entries("unit")) > 0 {
				fail("only ethN, bondN, bridgeN, l2tpN and vxlanN interfaces can have units")
			}
		} else if have, most := mtuOf(i), mtuOf(Interface{Name: i.card.Key, Node: i.card}); have > most {
			fail("mtu %d is larger than that of %s, which is %d", have, i.card.Key, most)
		}
		if i.Has("shaping-rate") && kindOf(i.Name) == netif.Dummy {
			fail("shaping-rate is not possible on dumN interfaces, they send nothing")
		}
		if i.Has("duplex") && !i.Has("speed") {
			fail("duplex needs a speed, both are negotiated otherwise")
		}
		if i.Str("duplex") == "half" && mbps(i.Str("speed")) > 1000 {
			fail("half duplex is not possible at this speed")
		}
		validateCarrier(c, i, fail)
		validateL2TP(c, i, fail)
		validateVXLAN(c, i, fail)
		wg := i.Get("wireguard")
		if kindOf(i.Name) != netif.WireGuard {
			if wg != nil {
				fail("only wgN interfaces can have a wireguard section")
			}
			continue
		}
		if wg == nil {
			fail("the wireguard section is missing")
			continue
		}
		validateOuter(c, i.Name, wg, fail)
		keys, nets := map[string]string{}, map[string]string{}
		for _, p := range wg.Entries("peer") {
			if k := p.Str("public-key"); k != "" {
				if o := keys[k]; o != "" {
					fail("peers %s and %s have the same public-key", o, p.Key)
				}
				keys[k] = p.Key
			}
			for _, a := range p.Strs("allowed-ips") {
				if o := nets[a]; o != "" {
					fail("allowed-ips %s is claimed by peers %s and %s", a, o, p.Key)
				}
				nets[a] = p.Key
			}
		}
	}
	return errs
}

// validateTags checks that each packet that arrives on a card belongs to one
// unit.
func validateTags(card Interface, fail func(string, ...any)) {
	single, double := map[netif.OuterTag]string{}, map[netif.OuterTag]string{}
	pairs := map[string]string{}
	for _, u := range card.Entries("unit") {
		tags := u.Get("vlan-tags")
		if (tags != nil) == u.Has("vlan-id") {
			fail("unit %s needs either vlan-id or vlan-tags; packets without a tag belong to %s itself", u.Key, card.Name)
			continue
		}
		outer := netif.OuterTag{ID: u.Int("vlan-id", 0), Protocol: netif.Dot1Q}
		if tags != nil {
			if !tags.Has("outer") {
				continue // reported because it is mandatory
			}
			outer = outerTag(tags)
		}
		pair := fmt.Sprint(outer, tags.Str("inner"))
		if o, used := pairs[pair]; used {
			fail("units %s and %s have the same VLAN tags", o, u.Key)
		}
		pairs[pair] = u.Key
		clash := func(one, two string) {
			fail("the only tag of unit %s is also the outer one of unit %s", one, two)
		}
		if tags.Has("inner") {
			double[outer] = u.Key
			if one, both := single[outer]; both {
				clash(one, u.Key)
			}
		} else {
			single[outer] = u.Key
			if two, both := double[outer]; both {
				clash(u.Key, two)
			}
		}
	}
}

const (
	defaultMTU       = 1500
	defaultTunnelMTU = 1420
)

// framedMTU is the default of tunnels that carry ethernet frames, and 0 for anything else.
func framedMTU(i Interface) int {
	switch kindOf(i.Name) {
	case netif.L2TP:
		return l2tpMTU(i)
	case netif.VXLAN:
		return vxlanMTU(i)
	}
	return 0
}

// mtuOf returns the MTU of an interface. Units have that of their card.
func mtuOf(i Interface) int {
	if b := ports(i.root)[i.Name]; b != "" { // large packets would be lost if it were smaller
		return i.root.Entry("interfaces", b).Int("mtu", defaultMTU)
	}
	if i.card != nil && framedMTU(Interface{Name: i.card.Key, Node: i.card}) > 0 && !i.card.Has("mtu") {
		// The frames in a tunnel have a limit, so the tags need room in them.
		tags := 4
		if i.Get("vlan-tags").Has("inner") {
			tags = 8
		}
		mtu := framedMTU(Interface{Name: i.card.Key, Node: i.card})
		if i.Node == nil { // the device of an outer tag
			return mtu
		}
		return i.Int("mtu", mtu-tags)
	}
	def := defaultMTU
	switch kindOf(i.Name) {
	case netif.WireGuard:
		def = defaultTunnelMTU
	case netif.GRE, netif.IPIP:
		def = carrierMTU(i)
	case netif.L2TP, netif.VXLAN:
		def = framedMTU(i)
	}
	return i.Int("mtu", i.card.Int("mtu", def))
}

// Check implements engine.Feature.
func (f Feature) Check(_ context.Context, c *config.Node) error {
	links, err := f.Net.Links()
	if err != nil {
		return err
	}
	var errs []error
	for _, i := range c.Entries("interfaces") {
		if kindOf(i.Key) == netif.Ethernet && find(links, i.Key) == nil {
			errs = append(errs, fmt.Errorf("%s does not exist", i.Key))
		}
		for _, m := range slices.Concat(i.Get("bundle").Strs("member"), keys(i.Get("bridge").Entries("member"))) {
			if kindOf(m) != netif.Ethernet {
				continue
			}
			if find(links, m) == nil {
				errs = append(errs, fmt.Errorf("%s: %s does not exist", i.Key, m))
			}
		}
	}
	return errors.Join(errs...)
}

func find(links []netif.Link, name string) *netif.Link {
	for i := range links {
		if links[i].Name == name {
			return &links[i]
		}
	}
	return nil
}

// Apply implements engine.Feature. One broken interface does not keep the
// others from being configured.
func (f Feature) Apply(_ context.Context, c *config.Node) error {
	links, err := f.Net.Links()
	if err != nil {
		return err
	}
	var errs []error
	note := func(name string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	for _, i := range vrf.All(c)[1:] {
		if find(links, vrf.Device(i.Name)) == nil {
			note("routing-instances "+i.Name, f.Net.CreateInstance(i.Name))
		}
	}
	links, err = f.dropServices(c, links)
	note("dns", err)
	note("tunnels", f.startOuters(c))
	wanted, member := devices(c), members(c)
	f.adopt(links, wanted, member, ports(c))
	links = f.leave(links, member, ports(c), note)
	// Those need their source address.
	slices.SortStableFunc(wanted, func(a, b Interface) int { return cmp.Compare(onL2TP(a.Name), onL2TP(b.Name)) })
	// The device of an outer tag takes those of the inner ones along.
	slices.SortStableFunc(links, func(a, b netif.Link) int { return depth(b) - depth(a) })
	replace := func(name string) {
		if f.StopDHCP != nil { // a client does not notice that its interface is a new one
			note("dhcp", f.StopDHCP(func(i string) bool { return i == name || strings.HasPrefix(i, name+".") }))
		}
		note(name, f.Net.Delete(name))
	}

	for _, l := range links {
		if l.Kind == netif.Ethernet && member[l.Name] != "" {
			continue // comes with its bundle
		}
		if n := slices.IndexFunc(wanted, func(i Interface) bool { return i.Name == l.Name }); n >= 0 {
			// The tag of a VLAN and the ends of a tunnel cannot change, so it is created again
			// below. All go before the first comes back, as tags may be swapped.
			if l.VLAN != nil && *l.VLAN != wanted[n].tag || replaced(c, l, wanted[n]) {
				replace(l.Name)
			} else if l.Bundled != nil && l.Bundled.Bundling != bundling(wanted[n].Get("bundle")) {
				replace(l.Name) // the same: none of this can change
			}
			continue
		}
		if l.Kind == netif.VRF {
			if c.Entry("routing-instances", vrf.FromDevice(l.Name)) == nil {
				note(l.Name, f.Net.Delete(l.Name))
			}
			continue
		}
		if (l.Kind == netif.VLAN || l.Kind == netif.VXLAN || l.Kind == netif.Bundle || l.Kind == netif.Bridge) && f.Shared != nil && !f.Shared[l.Name] {
			continue // of somebody else
		}
		if l.Kind == netif.Ethernet {
			if f.Shared == nil || f.Shared[l.Name] {
				note(l.Name, f.disable(l))
				delete(f.Shared, l.Name)
			}
		} else {
			note(l.Name, f.Net.Delete(l.Name))
			delete(f.Shared, l.Name)
		}
	}
	for _, i := range wanted { // their members may come first
		if kindOf(i.Name) == netif.Bridge && find(links, i.Name) == nil {
			note(i.Name, f.create(c, i))
		}
	}
	for _, i := range wanted {
		if member[i.Name] != "" {
			continue
		}
		note(i.Name, f.configure(c, i))
	}
	note("tunnels", f.finishOuters(c, len(errs) == 0))
	note("dhcp", f.SetDHCP(Clients(c)))
	return errors.Join(errs...)
}

// dropServices leaves the interfaces of DNS servers to those. Only if their routing
// instance goes away, they go first: the kernel would move them to the default one, and
// their addresses would be announced there.
func (f Feature) dropServices(c *config.Node, links []netif.Link) (others []netif.Link, err error) {
	var errs []error
	for _, l := range links {
		if l.Kind != netif.Dummy || !strings.HasPrefix(l.Name, dns.DevicePrefix) {
			others = append(others, l)
		} else if l.Instance != "" && c.Entry("routing-instances", l.Instance) == nil {
			errs = append(errs, f.Net.Delete(l.Name))
		}
	}
	return others, errors.Join(errs...)
}

// depth is 1 for VLANs with two tags, and negative for bundles, bridges and
// tunnels with frames, which take their units along.
func depth(l netif.Link) int {
	if l.Kind == netif.Bundle || l.Kind == netif.Bridge || l.Kind == netif.L2TP || l.Kind == netif.VXLAN {
		return -1
	}
	if l.Kind == netif.VRF {
		return -2 // takes the VXLANs along that it carries
	}
	if l.VLAN != nil && strings.Contains(l.VLAN.Parent, ".") {
		return 1
	}
	return 0
}

// Clients lists the interfaces that use DHCP.
func Clients(c *config.Node) (out []dhcp.Client) {
	for _, i := range List(c) {
		for _, fam := range i.Entries("family") {
			if fam.Has("dhcp") && !i.Disabled() {
				out = append(out, dhcp.Client{Interface: i.Name, Instance: vrf.Of(c, i.Name), V6: fam.Key == "inet6"})
			}
		}
	}
	return out
}

// setCard sets what belongs to the card itself. Whatever is not configured
// returns to what the card brings along.
func (f Feature) setCard(l netif.Link, mac, speed, duplex string) error {
	h := l.Hardware
	if h == nil {
		h = &netif.Hardware{}
	}
	if mac == "" {
		mac = h.PermanentMAC
	}
	var errs []error
	if mac != "" && mac != l.MAC {
		if err := f.Net.SetMAC(l.Name, mac); err != nil {
			errs = append(errs, fmt.Errorf("mac-address %s: %w", mac, err))
		}
	}
	return errors.Join(append(errs, f.setMode(l, speed, duplex))...)
}

// setMode sets how a card talks to the other end of the cable.
func (f Feature) setMode(l netif.Link, speed, duplex string) error {
	h := l.Hardware
	if h == nil {
		h = &netif.Hardware{}
	}
	switch want := (netif.LinkMode{Speed: mbps(speed), Duplex: cmp.Or(duplex, "full")}); {
	case speed != "" && h.LinkMode != want:
		if err := f.Net.SetLinkMode(l.Name, want); err != nil {
			return fmt.Errorf("speed %s: %w", speed, err)
		}
	case speed == "" && !h.Autoneg:
		// Cards that cannot negotiate stay as they are.
		if err := f.Net.SetLinkMode(l.Name, netif.LinkMode{Autoneg: true}); err != nil && !errors.Is(err, netif.ErrLinkMode) {
			return fmt.Errorf("negotiate the speed: %w", err)
		}
	}
	return nil
}

func offloads(i Interface) netif.Offloads {
	n := i.Get("offload")
	return netif.Offloads{NoRxChecksum: n.Has("no-receive-checksum"), NoTxChecksum: n.Has("no-transmit-checksum"), NoRxMerge: n.Has("no-receive-merge"), NoTxSegmentation: n.Has("no-transmit-segmentation"), Queues: n.Int("queues", 0), RingSize: n.Int("ring-size", 0)}
}

func (f Feature) shape(l netif.Link, rate string) error {
	var want, have uint64
	if rate != "" {
		want, _ = schema.BitsPerSecond(rate) // valid by its type
	}
	if l.Shaping != nil {
		have = l.Shaping.Rate
	}
	// Without classes, it is from an older version, in the network of a container. With those of
	// package qos, it is a left-over.
	// One without a rate is the default of a host of containers.
	shared := l.Shaping != nil && l.Shaping.Shared
	if !shared && have == want && (want == 0 || len(l.Shaping.Classes) > 0) {
		return nil
	}
	if err := f.Net.SetShaping(l.Name, want); err != nil {
		return fmt.Errorf("shaping-rate: %w", err)
	}
	return nil
}

func (f Feature) disable(l netif.Link) error {
	errs := []error{f.setCard(l, "", "", ""), f.Net.SetOffloads(l.Name, netif.Offloads{}), f.shape(l, ""), f.Net.SetAdvertised(l.Name, false, false), f.syncAddresses(l, nil)}
	if l.Instance != "" {
		errs = append(errs, f.Net.SetInstance(l.Name, ""))
	}
	if f.Shared == nil {
		errs = append(errs, f.setIPv6(l.Name, true))
	}
	if l.Up {
		errs = append(errs, f.Net.SetUp(l.Name, false))
	}
	return errors.Join(errs...)
}

// create makes an interface that is not a card.
func (f Feature) create(c *config.Node, i Interface) error {
	switch kind := kindOf(i.Name); kind {
	case netif.GRE, netif.IPIP:
		return f.createCarrier(c, i)
	case netif.L2TP:
		if err := f.Net.CreateL2TP(i.Name, sessionOf(c, i.Name, i.Get("l2tp"))); err != nil {
			return fmt.Errorf("l2tp: %w", err)
		}
		return nil
	case netif.VXLAN:
		if err := f.Net.CreateVXLAN(i.Name, segmentOf(c, i.Name, i.Get("vxlan")).VXLANSegment); err != nil {
			return fmt.Errorf("vxlan: %w", err)
		}
		return nil
	case netif.VLAN:
		return f.Net.CreateVLAN(i.Name, i.tag)
	case netif.Bridge:
		return f.Net.CreateBridge(i.Name)
	case netif.Bundle:
		return f.Net.CreateBundle(i.Name, bundling(i.Get("bundle")))
	default:
		return f.Net.Create(i.Name, kind)
	}
}

// shared lists the addresses that an interface shares with other routers. They come and go
// without a change of the configuration, so a commit leaves them alone.
func shared(c *config.Node, name string) (out []netip.Addr) {
	for _, g := range c.Get("protocols", "vrrp").Entry("interface", name).Entries("group") {
		for _, a := range g.Strs("virtual-address") {
			out = append(out, netip.MustParseAddr(a))
		}
	}
	return out
}

// configure sets up an interface. With classes, its queue belongs to those.
func (f Feature) configure(c *config.Node, i Interface) (err error) {
	instance := vrf.Of(c, i.Name)
	classes := c.Get("class-of-service").Entry("interface", i.Name) != nil
	shared := shared(c, i.Name)
	kind := kindOf(i.Name)
	// Read again each time: VLANs change with their parent.
	links, err := f.Net.Links()
	if err != nil {
		return err
	}
	l := find(links, i.Name)
	if l == nil {
		if kind == netif.Ethernet {
			return errors.New("does not exist")
		}
		if err := f.create(c, i); err != nil {
			return err
		}
		l = &netif.Link{Name: i.Name}
	}
	if f.Shared != nil && HasHosts(i.Name) {
		f.Shared[i.Name] = true
	}
	if kind == netif.Bundle {
		// The others keep working if a member is broken, or its card is gone.
		broken := f.join(links, *l, i)
		defer func() { err = errors.Join(broken, err) }()
	}
	var offloadErr error
	if kind == netif.Ethernet {
		if err := f.setCard(*l, i.Str("mac-address"), i.Str("speed"), i.Str("duplex")); err != nil {
			return err
		}
		// The card may be another one than when this was configured. The router
		// must stay reachable without it.
		offloadErr = f.Net.SetOffloads(i.Name, offloads(i))
	}
	if framedMTU(i) > 0 {
		own := ""
		if kind == netif.L2TP {
			own = sessionOf(c, i.Name, i.Get("l2tp")).MAC()
		} else {
			s := segmentOf(c, i.Name, i.Get("vxlan"))
			own = s.MAC()
			if err := f.Net.SetRemotes(i.Name, s.Remotes); err != nil {
				return fmt.Errorf("vxlan: %w", err)
			}
		}
		if mac := cmp.Or(i.Str("mac-address"), own); mac != l.MAC {
			if err := f.Net.SetMAC(i.Name, mac); err != nil {
				return fmt.Errorf("mac-address %s: %w", mac, err)
			}
		}
	}
	if kind == netif.Bridge {
		if err := f.configureBridge(links, *l, i); err != nil {
			return err
		}
	}
	if b := ports(c)[i.Name]; b != "" {
		if err := f.connect(c, *l, b, mtuOf(i)); err != nil {
			return err
		}
	} else {
		// In containers, leave does not know what an earlier process has connected.
		if err := f.disconnect(*l); err != nil {
			return err
		}
		if l.Instance != instance {
			if err := f.Net.SetInstance(i.Name, instance); err != nil {
				return fmt.Errorf("move to routing instance %q: %w", instance, err)
			}
		}
		// It stays off if connect was interrupted.
		if HasHosts(i.Name) && kind != netif.Bridge {
			if err := f.allowIPv6(i); err != nil {
				return err
			}
		}
	}
	// Interfaces may lose IPv6 addresses by the changes so far.
	if links, err = f.Net.Links(); err != nil {
		return err
	}
	if l = find(links, i.Name); l == nil {
		return errors.New("does not exist anymore")
	}
	if kind == netif.WireGuard {
		if err := f.Net.SetTunnel(i.Name, tunnel(c, i)); err != nil {
			return err
		}
	}
	if mtu := mtuOf(i); mtu != l.MTU {
		if err := f.Net.SetMTU(i.Name, mtu); err != nil {
			return fmt.Errorf("mtu %d: %w", mtu, err)
		}
		l.MTU = mtu
	}
	// Classes have a queue of their own, see package qos.
	if i.Disabled() || !classes {
		if err := f.shape(*l, i.Str("shaping-rate")); err != nil {
			return err
		}
	}
	v6 := i.Entry("family", "inet6")
	if HasHosts(i.Name) {
		if err := f.Net.SetAdvertised(i.Name, v6.Has("autoconf") || v6.Has("dhcp"), v6.Has("autoconf")); err != nil {
			return fmt.Errorf("router advertisements: %w", err)
		}
	}
	// Up comes first: the kernel drops IPv6 addresses when a link goes down.
	if up := !i.Disabled(); up != l.Up {
		if err := f.Net.SetUp(i.Name, up); err != nil {
			return err
		}
		if !up {
			if links, err = f.Net.Links(); err != nil {
				return err
			}
			if l = find(links, i.Name); l == nil {
				return errors.New("does not exist anymore")
			}
		}
	}
	var want []netip.Prefix
	for _, fam := range i.Entries("family") {
		for _, a := range fam.Entries("address") {
			want = append(want, netip.MustParsePrefix(a.Key))
		}
	}
	// Dynamic addresses belong to those who got them.
	for _, a := range l.Dynamic {
		if i.Disabled() {
			break
		}
		if slices.Contains(shared, a.Addr()) || a.Addr().Is4() && i.Entry("family", "inet").Has("dhcp") || a.Addr().Is6() && (v6.Has("dhcp") || v6.Has("autoconf")) {
			want = append(want, a)
		}
	}
	return errors.Join(offloadErr, f.syncAddresses(*l, want))
}

// minMTU6 is the least that the kernel needs for IPv6. Below, it drops all its addresses.
const minMTU6 = 1280

// syncAddresses adds before it removes, to keep sessions that can survive.
func (f Feature) syncAddresses(l netif.Link, want []netip.Prefix) error {
	var errs []error
	remove := func(a netip.Prefix) {
		if err := f.Net.DelAddress(l.Name, a); err != nil {
			errs = append(errs, fmt.Errorf("remove address %s: %w", a, err))
		}
	}
	add := func(a netip.Prefix) {
		if err := f.Net.AddAddress(l.Name, a); err != nil {
			errs = append(errs, fmt.Errorf("add address %s: %w", a, err))
		}
	}
	have := slices.Clone(l.Addresses)
	for _, a := range want {
		if slices.Contains(have, a) {
			continue
		}
		// The kernel has an IPv6 address only once, and keeps the length that it had.
		if i := slices.IndexFunc(have, func(h netip.Prefix) bool { return a.Addr().Is6() && h.Addr() == a.Addr() }); i >= 0 {
			remove(have[i])
			have = slices.Delete(have, i, i+1)
		}
		add(a)
	}
	linkLocal := func(a netip.Prefix) bool { return a.Addr().Is6() && a.Addr().IsLinkLocalUnicast() }
	kept, gone := slices.ContainsFunc(want, linkLocal), false
	for _, a := range have {
		switch {
		case slices.Contains(want, a):
		case linkLocal(a) && !slices.Contains(l.Assigned, a): // the kernel's own
			kept = true
		default:
			remove(a)
			gone = gone || linkLocal(a)
		}
	}
	// Without one, there is no neighbor discovery. The kernel makes its own only when the
	// link comes up, and not if there was the same already.
	if own := netif.LinkLocal(l.MAC); gone && !kept && own.IsValid() && l.MTU >= minMTU6 {
		add(own)
	}
	return errors.Join(errs...)
}

func tunnel(root *config.Node, i Interface) netif.Tunnel {
	c := i.Get("wireguard")
	t := netif.Tunnel{Mark: outer(root, i.Name, c).Mark(), PrivateKey: c.Str("private-key"), ListenPort: c.Int("listen-port", 0)}
	for _, p := range c.Entries("peer") {
		peer := netif.Peer{
			PublicKey: p.Str("public-key"), PresharedKey: p.Str("preshared-key"),
			Keepalive: time.Duration(p.Int("persistent-keepalive", 0)) * time.Second,
		}
		if e := p.Str("endpoint"); e != "" {
			peer.Endpoint = netip.MustParseAddrPort(e)
		}
		for _, a := range p.Strs("allowed-ips") {
			peer.AllowedIPs = append(peer.AllowedIPs, netip.MustParsePrefix(a))
		}
		t.Peers = append(t.Peers, peer)
	}
	return t
}
