package interfaces

import (
	"net/netip"
	"strconv"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/schema"
)

const vxlanPort = 4789

func vxlanSchema() *schema.Node {
	return &schema.Node{Name: "vxlan", Help: "Ethernet network of several routers (vxlanN only)", Children: append([]*schema.Node{
		{Name: "vni", Help: "Number of the network, the same at all ends", Kind: schema.Leaf, Type: schema.Uint(1, 1<<24-1), Required: true},
		{Name: "remote-address", Help: "Addresses of the other ends", Kind: schema.LeafList, Type: schema.Address, Required: true},
		{Name: "port", Help: "UDP port, the same at all ends (default: 4789)", Kind: schema.Leaf, Type: schema.Uint(1, 65535)},
	}, outerSchema("packets that carry the network")...)}
}

// Segment is a VXLAN interface.
type Segment struct {
	Name string
	netif.VXLANSegment
	Remotes  []netip.Addr
	Disabled bool
}

// Segments lists the VXLAN interfaces.
func Segments(root *config.Node) (out []Segment) {
	for _, i := range root.Entries("interfaces") {
		if n := i.Get("vxlan"); n != nil {
			out = append(out, segmentOf(root, i.Key, n))
		}
	}
	return out
}

func segmentOf(root *config.Node, name string, n *config.Node) Segment {
	o := outer(root, name, n)
	s := Segment{Name: name, Disabled: o.Disabled, VXLANSegment: netif.VXLANSegment{VNI: uint32(n.Int("vni", 0)), Port: uint16(n.Int("port", vxlanPort)), Instance: o.Instance}}
	for _, a := range n.Strs("remote-address") {
		s.Remotes = append(s.Remotes, netip.MustParseAddr(a))
	}
	for _, a := range o.Sources {
		if len(s.Remotes) > 0 && a.Is4() == s.Remotes[0].Is4() {
			s.Local = a
		}
	}
	return s
}

// vxlanMTU is what is left of an ethernet packet, with another ethernet header in it.
func vxlanMTU(i Interface) int {
	mtu := defaultMTU - 14 - 8 - 8 - 20
	for _, a := range i.Get("vxlan").Strs("remote-address") {
		if netip.MustParseAddr(a).Is6() {
			return mtu - 20
		}
	}
	return mtu
}

func validateVXLAN(root *config.Node, i Interface, fail func(string, ...any)) {
	n := i.Get("vxlan")
	if kindOf(i.Name) != netif.VXLAN {
		if n != nil {
			fail("only vxlanN interfaces can have a vxlan section")
		}
		return
	}
	if n == nil {
		fail("the vxlan section is missing")
		return
	}
	if !n.Has("remote-address") || !n.Has("vni") {
		return // reported because they are mandatory
	}
	validateSource(root, i.Name, n, fail)
	s := segmentOf(root, i.Name, n)
	for j, r := range s.Remotes {
		if r.Is4() != s.Remotes[0].Is4() {
			fail("remote-address %s and %s are not of the same family", s.Remotes[0], r)
			return
		}
		validateRemote(root, s.Instance, s.Local, r, fail)
		if j == 0 {
			validateLocal(n, s.Local, r, true, fail)
		}
	}
	validatePort(root, "port", s.Port, fail)
	for _, other := range Sessions(root) {
		if other.LocalPort == s.Port && !other.Disabled {
			fail("port %d is already used by %s", s.Port, other.Name)
		}
	}
	for _, other := range Segments(root) {
		if other.Name == i.Name {
			break
		}
		if other.VNI == s.VNI && other.Port == s.Port { // the kernel does not keep instances apart
			fail("vni %d is already used by %s, also if they are in different routing instances", s.VNI, other.Name)
		}
		// The socket of the default instance listens in all of them.
		if other.Port == s.Port && other.Instance != s.Instance && (other.Instance == "" || s.Instance == "") && !other.Disabled && !s.Disabled &&
			len(other.Remotes) > 0 && other.Remotes[0].Is4() == s.Remotes[0].Is4() {
			fail("port %d is already used by %s in another routing instance, which does not work if one of them is the default instance", s.Port, other.Name)
		}
	}
}

// reserved are the ports of DHCP and BFD. The firewall keeps the port of a tunnel for it alone.
var reserved = []uint16{67, 68, 546, 547, 3784, 3785, 4784}

// validatePort checks a port that the kernel uses for a tunnel.
func validatePort(root *config.Node, name string, port uint16, fail func(string, ...any)) {
	for _, r := range reserved {
		if port == r {
			fail("%s %d is needed for DHCP or BFD", name, port)
		}
	}
	for _, o := range Outers(root) {
		if port != 0 && !o.Disabled && o.Port == strconv.Itoa(int(port)) {
			fail("%s %d is already used by %s", name, port, o.Interface)
		}
	}
}
