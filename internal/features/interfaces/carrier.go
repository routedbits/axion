package interfaces

import (
	"cmp"
	"fmt"
	"net/netip"
	"strconv"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/schema"
)

func carrierSchema() *schema.Node {
	return &schema.Node{Name: "tunnel", Help: "Ends of the tunnel (greN and ipipN only)", Children: append([]*schema.Node{
		{Name: "remote-address", Help: "Address of the other end", Kind: schema.Leaf, Type: schema.Address, Required: true},
		{Name: "key", Help: "Number that tells tunnels between the same addresses apart (greN only)", Kind: schema.Leaf, Type: schema.Uint(1, 1<<32-1)},
	}, outerSchema("packets that carry the tunnel")...)}
}

// Carried is a GRE or IPIP tunnel.
type Carried struct {
	Name, Kind string
	netif.Carrier
	Disabled bool
}

// Carriers lists the GRE and IPIP tunnels.
func Carriers(root *config.Node) (out []Carried) {
	for _, i := range root.Entries("interfaces") {
		if n := i.Get("tunnel"); n.Has("remote-address") {
			out = append(out, Carried{i.Key, kindOf(i.Key), carrierOf(root, i.Key, n), i.Has("disable")})
		}
	}
	return out
}

func carrierOf(root *config.Node, name string, n *config.Node) netif.Carrier {
	o := outer(root, name, n)
	c := netif.Carrier{Instance: o.Instance}
	c.Remote, _ = netip.ParseAddr(n.Str("remote-address")) // may be missing
	key, _ := strconv.ParseUint(cmp.Or(n.Str("key"), "0"), 10, 32)
	c.Key = uint32(key)
	for _, a := range o.Sources {
		if a.Is4() == c.Remote.Is4() {
			c.Local = a
		}
	}
	return c
}

func isCarrier(kind string) bool { return kind == netif.GRE || kind == netif.IPIP }

// carrierMTU is what is left of an ethernet packet.
func carrierMTU(i Interface) int {
	n := i.Get("tunnel")
	mtu := defaultMTU - 20
	if a, err := netip.ParseAddr(n.Str("remote-address")); err == nil && a.Is6() {
		mtu = defaultMTU - 40
	}
	if kindOf(i.Name) == netif.GRE {
		mtu -= 4
		if n.Has("key") {
			mtu -= 4
		}
	}
	return mtu
}

func validateCarrier(root *config.Node, i Interface, fail func(string, ...any)) {
	n, kind := i.Get("tunnel"), kindOf(i.Name)
	if !isCarrier(kind) {
		if n != nil {
			fail("only greN and ipipN interfaces can have a tunnel section")
		}
		return
	}
	if n == nil {
		fail("the tunnel section is missing")
		return
	}
	if !n.Has("remote-address") {
		return // reported because it is mandatory
	}
	validateSource(root, i.Name, n, fail)
	c := carrierOf(root, i.Name, n)
	validateRemote(root, c.Instance, c.Local, c.Remote, fail)
	validateLocal(n, c.Local, c.Remote, c.Remote.Is6(), fail) // over IPv6, the kernel would send nothing
	if n.Has("key") && kind != netif.GRE {
		fail("only greN interfaces can have a key")
	}
	if mtu := i.Int("mtu", 1280); kind == netif.IPIP && c.Remote.Is4() && mtu < 1280 {
		fail("mtu %d: this tunnel needs at least 1280", mtu) // says the kernel, because of IPv6
	}
	for _, other := range Carriers(root) {
		if other.Name == i.Name {
			break
		}
		// The kernel does not keep the default instance apart for this kind.
		if kind == netif.IPIP && other.Kind == kind && c.Remote.Is4() && other.Remote == c.Remote && other.Instance != c.Instance && (other.Instance == "" || c.Instance == "") {
			fail("%s has the same remote-address in another routing instance, which does not work if one of them is the default instance", other.Name)
		}
		if other.Kind == kind && other.Carrier == c {
			hint := ""
			if kind == netif.GRE {
				hint = ", which need different keys"
			}
			fail("the tunnel has the same ends as %s%s", other.Name, hint)
		}
	}
}

func validateRemote(root *config.Node, instance string, local, remote netip.Addr, fail func(string, ...any)) {
	if remote.IsUnspecified() || remote.IsMulticast() || remote.IsLoopback() || remote.IsLinkLocalUnicast() {
		fail("remote-address %s cannot be the other end of a tunnel", remote)
	}
	if remote == local || configured(root, instance, remote) {
		fail("remote-address %s belongs to this router", remote)
	}
}

// validateLocal checks the source address of a tunnel. Some kinds need one.
func validateLocal(n *config.Node, local, remote netip.Addr, required bool, fail func(string, ...any)) {
	switch {
	case local.IsValid():
	case n.Has("local-interface"):
		fail("local-interface %s has no address of the same family as the remote-address", n.Str("local-interface"))
	case required && !n.Has("local-address"):
		fail("the tunnel needs a local-address or local-interface")
	}
	for _, a := range n.Strs("local-address") {
		if netip.MustParseAddr(a).Is4() != remote.Is4() {
			fail("local-address %s is not of the same family as the remote-address", a)
		}
	}
}

// replaced tells whether an existing tunnel has to be created again, because its
// ends cannot change.
func replaced(c *config.Node, l netif.Link, i Interface) bool {
	if l.L2TP != nil && kindOf(i.Name) == netif.L2TP {
		return *l.L2TP != sessionOf(c, i.Name, i.Get("l2tp"))
	}
	if l.VXLAN != nil && kindOf(i.Name) == netif.VXLAN {
		return *l.VXLAN != segmentOf(c, i.Name, i.Get("vxlan")).VXLANSegment
	}
	if l.Tunnel == nil || !isCarrier(kindOf(i.Name)) {
		return false
	}
	return l.Kind != kindOf(i.Name) || *l.Tunnel != carrierOf(c, i.Name, i.Get("tunnel"))
}

func (f Feature) createCarrier(c *config.Node, i Interface) error {
	if err := f.Net.CreateCarrier(i.Name, kindOf(i.Name), carrierOf(c, i.Name, i.Get("tunnel"))); err != nil {
		return fmt.Errorf("tunnel: %w", err)
	}
	return nil
}
