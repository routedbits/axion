package interfaces

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/schema"
)

// Others decide how many addresses a bridge learns, and how much of what they send goes to
// everybody, so both have a limit.
const (
	defaultMaxMACs   = 8192
	defaultFloodRate = 1000
)

// portType is what can be a member of a bridge.
var portType = schema.Pointing(schema.Match("<ethN|bondN|l2tpN|vxlanN[.UNIT]>", `((eth|bond)(0|[1-9][0-9]{0,3})|(l2tp|vxlan)[1-9][0-9]{0,3})(\.`+number+`)?`), Path,
	func(_ string, path []string) string { return nameAt(path) })

func bridgeNode() *schema.Node {
	return &schema.Node{Name: "bridge", Help: "Interfaces that are connected on layer 2, like the ports of a switch (bridgeN only)", Children: []*schema.Node{
		{Name: "member", Help: "Interface in this bridge. It has no addresses or units of its own", Kind: schema.List, Type: portType, Children: []*schema.Node{
			{Name: "mac-limit", Help: "Most hosts behind this member. Packets of further ones are dropped. Default: no limit of its own", Kind: schema.Leaf, Type: schema.Uint(1, 65536)},
		}},
		{Name: "mac-limit", Help: "Most hosts that are remembered. Packets to further ones go to all members. Default: 8192", Kind: schema.Leaf, Type: schema.Uint(1, 1<<20)},
		{Name: "flood-rate", Help: "Broadcast and multicast packets per second that each member may send. Default: 1000", Kind: schema.Leaf, Type: schema.Uint(1, 10_000_000)},
		{Name: "between-tunnels", Help: "Also pass packets from one l2tpN or vxlanN to another, for the center of a star", Kind: schema.Flag},
	}}
}

func keys(l []*config.Node) []string {
	out := make([]string, len(l))
	for i, n := range l {
		out[i] = n.Key
	}
	return out
}

// ports returns the bridges by the names of their members.
func ports(c *config.Node) map[string]string {
	out := map[string]string{}
	for _, i := range c.Entries("interfaces") {
		for _, m := range i.Get("bridge").Entries("member") {
			out[m.Key] = i.Key
		}
	}
	return out
}

// Bridged is a bridge as the firewall needs it.
type Bridged struct {
	Name      string
	FloodRate int
	Members   []BridgedMember
	// Closed means that the router itself is not a part of the network.
	Closed bool
}

// BridgedMember is a member of it.
type BridgedMember struct {
	Name    string
	MaxMACs int // 0 without a limit
}

// Bridges lists the bridges.
func Bridges(c *config.Node) (out []Bridged) {
	for _, i := range c.Entries("interfaces") {
		if kindOf(i.Key) != netif.Bridge {
			continue
		}
		b := Bridged{Name: i.Key, FloodRate: i.Get("bridge").Int("flood-rate", defaultFloodRate), Closed: closed(i)}
		for _, m := range i.Get("bridge").Entries("member") {
			b.Members = append(b.Members, BridgedMember{m.Key, m.Int("mac-limit", 0)})
		}
		out = append(out, b)
	}
	return out
}

// closed tells whether a bridge only connects its members: without a family, the router does
// not take part in the network.
func closed(bridge *config.Node) bool { return len(bridge.Entries("family")) == 0 }

func validateBridges(c *config.Node, owner map[string]string) (errs []error) {
	for _, i := range c.Entries("interfaces") {
		fail := func(format string, a ...any) {
			errs = append(errs, fmt.Errorf("interfaces "+i.Key+": "+format, a...))
		}
		b := i.Get("bridge")
		if kindOf(i.Key) != netif.Bridge {
			if b != nil {
				fail("only bridgeN interfaces can have a bridge section")
			}
			continue
		}
		list := b.Entries("member")
		if len(list) == 0 {
			fail("the bridge needs members")
		}
		for _, x := range list {
			m := x.Key
			if o := owner[m]; o != "" {
				if kindOf(o) == netif.Bridge { // for bundles, see checkReferences
					fail("%s is already a member of %s", m, o)
				}
				continue
			}
			owner[m] = i.Key
			n := Find(c, m)
			if n == nil && kindOf(m) != netif.Ethernet {
				fail("member %s is not configured", m)
			}
			for _, name := range []string{"family", "unit", "mtu", "mac-address"} {
				if n.Has(name) || len(n.Entries(name)) > 0 {
					fail("member %s must not have %s, which belongs to %s", m, name, i.Key)
				}
			}
			tunnel, _, _ := strings.Cut(m, ".")
			for _, section := range []string{"l2tp", "vxlan"} {
				if t := c.Entry("interfaces", tunnel).Get(section); t != nil && inside(c, i.Key, outer(c, tunnel, t)) {
					fail("member %s has its source address on %s, and cannot carry itself", m, i.Key)
				}
			}
		}
	}
	return errs
}

// inside tells whether the packets that carry a tunnel start on a bridge.
func inside(c *config.Node, bridge string, o Outer) bool {
	for _, i := range List(c) {
		if i.Name != bridge && !strings.HasPrefix(i.Name, bridge+".") {
			continue
		}
		for _, a := range o.Sources {
			if hasAddress(i, a) {
				return true
			}
		}
	}
	return false
}

// configureBridge sets what belongs to the bridge itself.
func (f Feature) configureBridge(links []netif.Link, l netif.Link, i Interface) error {
	if err := f.Net.SetMaxMACs(i.Name, i.Get("bridge").Int("mac-limit", defaultMaxMACs)); err != nil {
		return fmt.Errorf("mac-limit: %w", err)
	}
	if mac := cmp.Or(i.Str("mac-address"), bridgeMAC(links, i.Name)); mac != "" && mac != l.MAC {
		if err := f.Net.SetMAC(i.Name, mac); err != nil {
			return fmt.Errorf("mac-address %s: %w", mac, err)
		}
	}
	if closed(i.Node) {
		return f.setIPv6(i.Name, false)
	}
	return f.allowIPv6(i)
}

// bridgeMAC stays the same whatever the members are. All cards together make it differ from
// that of other routers: one alone may have the default address of a hypervisor.
func bridgeMAC(links []netif.Link, name string) string {
	var cards []string
	for _, l := range links {
		if h := l.Hardware; h != nil && h.PermanentMAC != "" {
			cards = append(cards, h.PermanentMAC)
		}
	}
	if len(cards) == 0 {
		return "" // it keeps the one that it was created with
	}
	slices.Sort(cards)
	return netif.MadeUpMAC(strings.Join(cards, " "), name)
}

// connect makes an interface a member of a bridge.
func (f Feature) connect(c *config.Node, l netif.Link, bridge string, mtu int) error {
	kind := kindOf(strings.Split(l.Name, ".")[0])
	isolated := (kind == netif.L2TP || kind == netif.VXLAN) && !c.Entry("interfaces", bridge).Get("bridge").Has("between-tunnels")
	// Before, so that it does not show up in the network by itself.
	if err := f.setIPv6(l.Name, false); err != nil {
		return err
	}
	if l.Port != nil && l.Port.Bridge == bridge && l.Port.Isolated == isolated {
		return nil
	}
	// Also before: the bridge and its units would take over a smaller one.
	if l.MTU != mtu {
		if err := f.Net.SetMTU(l.Name, mtu); err != nil {
			return fmt.Errorf("mtu %d: %w", mtu, err)
		}
	}
	if err := f.Net.SetBridge(l.Name, bridge, isolated); err != nil {
		return fmt.Errorf("become a member of %s: %w", bridge, err)
	}
	return nil
}

// disconnect undoes connect. Whoever is interrupted in between finds it a member
// and starts again.
func (f Feature) disconnect(l netif.Link) error {
	if l.Port == nil {
		return nil
	}
	if f.Shared == nil { // in containers, configure knows whether it is wanted
		if err := f.setIPv6(l.Name, true); err != nil {
			return err
		}
	}
	if err := f.Net.SetInstance(l.Name, ""); err != nil {
		return fmt.Errorf("leave %s: %w", l.Port.Bridge, err)
	}
	return nil
}

// allowIPv6 turns it on. Container runtimes turn it off on purpose, where nobody wants it.
func (f Feature) allowIPv6(i Interface) error {
	if f.Shared != nil && i.Entry("family", "inet6") == nil {
		return nil
	}
	return f.setIPv6(i.Name, true)
}

func (f Feature) setIPv6(name string, on bool) error {
	if err := f.Net.SetIPv6(name, on); err != nil {
		return fmt.Errorf("IPv6: %w", err)
	}
	return nil
}
