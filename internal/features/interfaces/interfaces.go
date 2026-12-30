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
	"strings"
	"time"

	"github.com/jvoss/axion/internal/config"
	"github.com/jvoss/axion/internal/dhcp"
	"github.com/jvoss/axion/internal/netif"
	"github.com/jvoss/axion/internal/schema"
	"github.com/jvoss/axion/internal/vrf"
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
}

// Name implements engine.Feature.
func (Feature) Name() string { return "interfaces" }

// maxName is the longest name of an interface in Linux.
const maxName = 15

const number = `(0|[1-9][0-9]{0,3})`

// NameType accepts the names of configurable interfaces.
var NameType = schema.Match("<ethN[.N[.N]]|dumN|wgN>", `eth`+number+`(\.`+number+`){0,2}|(dum|wg)`+number)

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
	case strings.Contains(name, "."):
		return netif.VLAN
	}
	return netif.Ethernet
}

// Schema implements engine.Feature.
func (Feature) Schema() []*schema.Node {
	return []*schema.Node{{
		Name: "interfaces", Help: "Network interfaces", Kind: schema.List, Grouped: true, Type: NameType,
		Children: []*schema.Node{
			{Name: "description", Help: "Free text", Kind: schema.Leaf, Type: schema.Text},
			{Name: "disable", Help: "Keep the interface down", Kind: schema.Flag},
			{Name: "vlan", Help: "Tag of the packets that belong to this part of a card, or of another VLAN (ethN.N and ethN.N.N only)", Children: []*schema.Node{
				{Name: "id", Help: "VLAN ID", Kind: schema.Leaf, Type: schema.Uint(1, 4094), Required: true},
				{Name: "protocol", Help: "Kind of the tag (default: 802.1q); providers often use 802.1ad for the outer one of two", Kind: schema.Leaf, Type: schema.Enum(netif.Dot1Q, netif.Dot1AD)},
			}},
			{Name: "mtu", Help: "Maximum packet size in bytes, without VLAN tags", Kind: schema.Leaf, Type: schema.Uint(576, 9216)},
			{Name: "shaping-rate", Help: "Limit of what is sent, shared fairly between flows (not dumN)", Kind: schema.Leaf, Type: schema.Bandwidth},
			{Name: "mac-address", Help: "MAC address instead of the one of the card (ethN only)", Kind: schema.Leaf, Type: macType},
			{Name: "speed", Help: "Fixed speed instead of negotiation (ethN only)", Kind: schema.Leaf, Type: schema.Enum(speedNames()...)},
			{Name: "duplex", Help: "Duplex mode for a fixed speed", Kind: schema.Leaf, Type: schema.Enum("full", "half")},
			{
				Name: "family", Help: "Protocol family", Kind: schema.List, Type: schema.Enum("inet", "inet6"),
				Children: []*schema.Node{
					{Name: "address", Help: "Interface address", Kind: schema.List, Type: schema.InterfaceAddress},
					{Name: "dhcp", Help: "Get an address, and with inet also routes, from a DHCP server (ethN and its VLANs only)", Kind: schema.Flag},
					{Name: "autoconf", Help: "Get an address and a route from router advertisements (ethN and its VLANs, inet6 only)", Kind: schema.Flag},
				},
			},
			{Name: "wireguard", Help: "WireGuard tunnel (wgN only)", Children: []*schema.Node{
				{Name: "private-key", Help: "Private key of this router", Kind: schema.Leaf, Type: schema.Key32, Secret: true, Required: true},
				{Name: "listen-port", Help: "UDP port", Kind: schema.Leaf, Type: schema.Uint(1, 65535)},
				{Name: "peer", Help: "Remote end", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
					{Name: "public-key", Help: "Public key of the peer", Kind: schema.Leaf, Type: schema.Key32, Required: true},
					{Name: "preshared-key", Help: "Additional symmetric key", Kind: schema.Leaf, Type: schema.Key32, Secret: true},
					{Name: "endpoint", Help: "Where to reach the peer", Kind: schema.Leaf, Type: schema.Endpoint},
					{Name: "allowed-ips", Help: "Prefixes routed to and accepted from the peer", Kind: schema.LeafList, Type: schema.Prefix},
					{Name: "persistent-keepalive", Help: "Seconds between keepalives", Kind: schema.Leaf, Type: schema.Uint(1, 65535)},
				}},
			}},
		},
	}}
}

// Validate implements engine.Feature.
func (Feature) Validate(c *config.Node) []error {
	var errs []error
	owner := map[netip.Addr]string{}
	tags := map[netif.VLANTag]string{}
	for _, i := range c.Entries("interfaces") {
		fail := func(format string, a ...any) {
			errs = append(errs, fmt.Errorf("interfaces "+i.Key+": "+format, a...))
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
				if a.IsLinkLocalUnicast() && a.Is6() {
					continue // unique per link only
				}
				if o, used := owner[a]; used {
					fail("address %s is already used on %s", a, o)
				}
				owner[a] = i.Key
			}
			if k := kindOf(i.Key); k != netif.Ethernet && k != netif.VLAN && (f.Has("dhcp") || f.Has("autoconf")) {
				fail("dhcp and autoconf are only possible on ethN interfaces and their VLANs")
			}
			if f.Key == "inet" && f.Has("autoconf") {
				fail("autoconf is only possible for family inet6, use dhcp")
			}
			if f.Key == "inet6" && len(f.Children) > 0 && mtuOf(c, i) < 1280 {
				fail("IPv6 needs an mtu of at least 1280")
			}
		}
		if kindOf(i.Key) != netif.Ethernet {
			for _, name := range []string{"mac-address", "speed", "duplex"} {
				if i.Has(name) {
					fail("%s is only possible on ethN interfaces", name)
				}
			}
		}
		validateVLAN(c, i, fail)
		if kindOf(i.Key) == netif.VLAN && i.Get("vlan").Has("id") {
			tag := tagOf(i)
			if o, used := tags[tag]; used {
				fail("vlan id %d is already used on %s", tag.ID, o)
			}
			tags[tag] = i.Key
		}
		if i.Has("shaping-rate") && kindOf(i.Key) == netif.Dummy {
			fail("shaping-rate is not possible on dumN interfaces, they send nothing")
		}
		if i.Has("duplex") && !i.Has("speed") {
			fail("duplex needs a speed, both are negotiated otherwise")
		}
		if i.Str("duplex") == "half" && mbps(i.Str("speed")) > 1000 {
			fail("half duplex is not possible at this speed")
		}
		wg := i.Get("wireguard")
		if kindOf(i.Key) != netif.WireGuard {
			if wg != nil {
				fail("only wgN interfaces can have a wireguard section")
			}
			continue
		}
		if wg == nil {
			fail("the wireguard section is missing")
			continue
		}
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

func validateVLAN(c, i *config.Node, fail func(string, ...any)) {
	parent, ok := netif.ParentOf(i.Key)
	if !ok {
		if i.Has("vlan") {
			fail("a vlan section is only possible for parts of a card, such as eth0.5")
		}
		return
	}
	if !i.Has("vlan") {
		fail("the vlan section is missing")
	}
	if len(i.Key) > maxName {
		fail("the name is longer than %d characters", maxName)
	}
	p := c.Entry("interfaces", parent)
	if p == nil {
		fail("needs %s, which is not configured", parent)
		return
	}
	if have, most := mtuOf(c, i), mtuOf(c, p); have > most {
		fail("mtu %d is larger than that of %s, which is %d", have, parent, most)
	}
}

const (
	defaultMTU       = 1500
	defaultTunnelMTU = 1420
)

// mtuOf returns the MTU of an interface. VLANs have that of their parent.
func mtuOf(c, i *config.Node) int {
	def := defaultMTU
	if kindOf(i.Key) == netif.WireGuard {
		def = defaultTunnelMTU
	}
	if parent, ok := netif.ParentOf(i.Key); ok {
		if p := c.Entry("interfaces", parent); p != nil {
			def = mtuOf(c, p)
		}
	}
	return i.Int("mtu", def)
}

// disabled tells whether an interface, or what it is a part of, is disabled.
func disabled(c, i *config.Node) bool {
	if i.Has("disable") {
		return true
	}
	parent, ok := netif.ParentOf(i.Key)
	if !ok {
		return false
	}
	p := c.Entry("interfaces", parent)
	return p == nil || disabled(c, p)
}

// depth is 0 for an interface, and one more for each VLAN tag.
func depth(name string) int { return strings.Count(name, ".") }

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
	// VLANs go before what they are a part of, and come after it.
	slices.SortStableFunc(links, func(a, b netif.Link) int { return depth(b.Name) - depth(a.Name) })
	for _, l := range links {
		if i := c.Entry("interfaces", l.Name); i != nil {
			// The tag of an existing VLAN cannot change. It is created again
			// below, and so are VLANs inside of it, which go with it. All go
			// before the first comes back, as tags may be swapped.
			if l.VLAN != nil && *l.VLAN != tagOf(i) {
				note(l.Name, f.Net.Delete(l.Name))
			}
			continue
		}
		if l.Kind == netif.VRF {
			if c.Entry("routing-instances", vrf.FromDevice(l.Name)) == nil {
				note(l.Name, f.Net.Delete(l.Name))
			}
			continue
		}
		if l.Kind == netif.VLAN && f.Shared != nil && !f.Shared[l.Name] {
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
	wanted := slices.Clone(c.Entries("interfaces"))
	slices.SortStableFunc(wanted, func(a, b *config.Node) int { return depth(a.Key) - depth(b.Key) })
	for _, i := range wanted {
		note(i.Key, f.configure(c, i))
	}
	note("dhcp", f.SetDHCP(Clients(c)))
	return errors.Join(errs...)
}

// Clients lists the interfaces that use DHCP.
func Clients(c *config.Node) (out []dhcp.Client) {
	for _, i := range c.Entries("interfaces") {
		for _, fam := range i.Entries("family") {
			if fam.Has("dhcp") && !disabled(c, i) {
				out = append(out, dhcp.Client{Interface: i.Key, Instance: vrf.Of(c, i.Key), V6: fam.Key == "inet6"})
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
	switch want := (netif.LinkMode{Speed: mbps(speed), Duplex: cmp.Or(duplex, "full")}); {
	case speed != "" && h.LinkMode != want:
		if err := f.Net.SetLinkMode(l.Name, want); err != nil {
			errs = append(errs, fmt.Errorf("speed %s: %w", speed, err))
		}
	case speed == "" && !h.Autoneg:
		// Cards that cannot negotiate stay as they are.
		if err := f.Net.SetLinkMode(l.Name, netif.LinkMode{Autoneg: true}); err != nil && !errors.Is(err, netif.ErrLinkMode) {
			errs = append(errs, fmt.Errorf("negotiate the speed: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (f Feature) shape(l netif.Link, rate string) error {
	var want, have uint64
	if rate != "" {
		want, _ = schema.BitsPerSecond(rate) // valid by its type
	}
	if l.Shaping != nil {
		have = l.Shaping.Rate
	}
	if have == want {
		return nil
	}
	if err := f.Net.SetShaping(l.Name, want); err != nil {
		return fmt.Errorf("shaping-rate: %w", err)
	}
	return nil
}

func (f Feature) disable(l netif.Link) error {
	errs := []error{f.setCard(l, "", "", ""), f.shape(l, ""), f.Net.SetAdvertised(l.Name, false, false), f.syncAddresses(l.Name, l.Addresses, nil)}
	if l.Instance != "" {
		errs = append(errs, f.Net.SetInstance(l.Name, ""))
	}
	if l.Up {
		errs = append(errs, f.Net.SetUp(l.Name, false))
	}
	return errors.Join(errs...)
}

func tagOf(i *config.Node) netif.VLANTag {
	parent, _ := netif.ParentOf(i.Key)
	v := i.Get("vlan")
	return netif.VLANTag{Parent: parent, ID: v.Int("id", 0), Protocol: cmp.Or(v.Str("protocol"), netif.Dot1Q)}
}

// create makes an interface that is not a card.
func (f Feature) create(i *config.Node) error {
	if kindOf(i.Key) == netif.VLAN {
		return f.Net.CreateVLAN(i.Key, tagOf(i))
	}
	return f.Net.Create(i.Key, kindOf(i.Key))
}

func (f Feature) configure(c, i *config.Node) error {
	kind, instance := kindOf(i.Key), vrf.Of(c, i.Key)
	// Read again each time: VLANs change with their parent.
	links, err := f.Net.Links()
	if err != nil {
		return err
	}
	l := find(links, i.Key)
	if l == nil {
		if kind == netif.Ethernet {
			return errors.New("does not exist")
		}
		if err := f.create(i); err != nil {
			return err
		}
		l = &netif.Link{Name: i.Key}
	}
	if f.Shared != nil && (kind == netif.Ethernet || kind == netif.VLAN) {
		f.Shared[i.Key] = true
	}
	if kind == netif.Ethernet {
		if err := f.setCard(*l, i.Str("mac-address"), i.Str("speed"), i.Str("duplex")); err != nil {
			return err
		}
	}
	if l.Instance != instance {
		if err := f.Net.SetInstance(i.Key, instance); err != nil {
			return fmt.Errorf("move to routing instance %q: %w", instance, err)
		}
	}
	// Interfaces may lose IPv6 addresses by the changes so far.
	if links, err = f.Net.Links(); err != nil {
		return err
	}
	if l = find(links, i.Key); l == nil {
		return errors.New("does not exist anymore")
	}
	if kind == netif.WireGuard {
		if err := f.Net.SetTunnel(i.Key, tunnel(i.Get("wireguard"))); err != nil {
			return err
		}
	}
	if mtu := mtuOf(c, i); mtu != l.MTU {
		if err := f.Net.SetMTU(i.Key, mtu); err != nil {
			return fmt.Errorf("mtu %d: %w", mtu, err)
		}
	}
	if err := f.shape(*l, i.Str("shaping-rate")); err != nil {
		return err
	}
	v6 := i.Entry("family", "inet6")
	if kind == netif.Ethernet || kind == netif.VLAN {
		if err := f.Net.SetAdvertised(i.Key, v6.Has("autoconf") || v6.Has("dhcp"), v6.Has("autoconf")); err != nil {
			return fmt.Errorf("router advertisements: %w", err)
		}
	}
	// Up comes first: the kernel drops IPv6 addresses when a link goes down.
	if up := !disabled(c, i); up != l.Up {
		if err := f.Net.SetUp(i.Key, up); err != nil {
			return err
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
		if disabled(c, i) {
			break
		}
		if a.Addr().Is4() && i.Entry("family", "inet").Has("dhcp") || a.Addr().Is6() && (v6.Has("dhcp") || v6.Has("autoconf")) {
			want = append(want, a)
		}
	}
	return f.syncAddresses(i.Key, l.Addresses, want)
}

// syncAddresses adds before it removes, to keep sessions that can survive.
func (f Feature) syncAddresses(name string, have, want []netip.Prefix) error {
	var errs []error
	for _, a := range want {
		if !slices.Contains(have, a) {
			if err := f.Net.AddAddress(name, a); err != nil {
				errs = append(errs, fmt.Errorf("add address %s: %w", a, err))
			}
		}
	}
	for _, a := range have {
		// Link-local IPv6 addresses belong to the kernel.
		if slices.Contains(want, a) || a.Addr().Is6() && a.Addr().IsLinkLocalUnicast() {
			continue
		}
		if err := f.Net.DelAddress(name, a); err != nil {
			errs = append(errs, fmt.Errorf("remove address %s: %w", a, err))
		}
	}
	return errors.Join(errs...)
}

func tunnel(c *config.Node) netif.Tunnel {
	t := netif.Tunnel{PrivateKey: c.Str("private-key"), ListenPort: c.Int("listen-port", 0)}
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
