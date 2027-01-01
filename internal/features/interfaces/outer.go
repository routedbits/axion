package interfaces

import (
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/vrf"
)

// Outer is how the packets that carry a tunnel travel, as opposed to those
// inside of it.
type Outer struct {
	Interface string // the tunnel
	Instance  string
	Sources   []netip.Addr // at most one per address family
	Port      string       // where the peers send to, if it is configured
	Disabled  bool
}

// outerSchema has the same names as the source of BGP sessions.
func outerSchema(packets string) []*schema.Node {
	instance := vrf.Selector()
	instance.Help = "Routing instance of the " + packets + " (default: default)"
	return []*schema.Node{
		instance,
		{Name: "local-address", Help: "Source address of the " + packets + ", one per address family", Kind: schema.LeafList, Type: schema.Address},
		{Name: "local-interface", Help: "Take the source addresses from this interface, such as dum0", Kind: schema.Leaf, Type: NameType},
	}
}

// Mark is on the encrypted packets, so that routing rules and the firewall know
// them. It changes with the instance: the kernel then forgets the source
// address that it used before. It is 0 if nothing is special about the packets.
func (o Outer) Mark() uint32 {
	if o.Instance == "" && len(o.Sources) == 0 {
		return 0
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(o.Interface + " " + o.Instance))
	return 1<<31 | h.Sum32()
}

// Outers lists the tunnels.
func Outers(root *config.Node) (out []Outer) {
	for _, i := range root.Entries("interfaces") {
		if wg := i.Get("wireguard"); wg != nil {
			out = append(out, outer(root, i.Key, wg))
		}
	}
	return out
}

func outer(root *config.Node, name string, n *config.Node) Outer {
	o := Outer{Interface: name, Instance: vrf.Selected(n), Port: n.Str("listen-port"), Disabled: root.Entry("interfaces", name).Has("disable")}
	for _, a := range n.Strs("local-address") {
		o.Sources = append(o.Sources, netip.MustParseAddr(a))
	}
	from := n.Str("local-interface")
	if from == "" || vrf.Of(root, from) != o.Instance {
		return o
	}
	for _, family := range []string{"inet", "inet6"} {
		for _, e := range Find(root, from).Entry("family", family).Entries("address") {
			if a := netip.MustParsePrefix(e.Key).Addr(); !a.IsLinkLocalUnicast() {
				o.Sources = append(o.Sources, a)
				break
			}
		}
	}
	return o
}

// validateOuter is for tunnels that need the firewall to have an instance.
func validateOuter(root *config.Node, name string, n *config.Node, fail func(string, ...any)) {
	o := outer(root, name, n)
	for _, other := range Outers(root) {
		if other.Instance != "" && o.Port == "" {
			// The firewall has to know the port to tell instances apart.
			fail("listen-port is missing, which all tunnels need if one of them, such as %s, has a routing-instance", other.Interface)
			break
		}
		if other.Interface < name && !o.Disabled && !other.Disabled && o.Port != "" && o.Port == other.Port {
			fail("listen-port %s is already used by %s, also if they are in different routing instances", o.Port, other.Interface)
		}
		if other.Interface != name && o.Mark() != 0 && other.Mark() == o.Mark() {
			fail("this name cannot be used together with %s, please choose another number", other.Interface)
		}
	}
	validateSource(root, name, n, fail)
}

func validateSource(root *config.Node, name string, n *config.Node, fail func(string, ...any)) {
	o := outer(root, name, n)
	where := "the default routing instance"
	if o.Instance != "" {
		where = "routing instance " + o.Instance
	}
	if from := n.Str("local-interface"); from != "" {
		switch {
		case n.Has("local-address"):
			fail("local-address and local-interface exclude each other")
		case len(o.Sources) == 0:
			fail("local-interface %s has no fitting address in %s", from, where)
		}
		return
	}
	seen := map[bool]bool{}
	for _, a := range o.Sources {
		if seen[a.Is4()] {
			fail("local-address %s: only one address per family is possible", a)
		}
		seen[a.Is4()] = true
		if a.IsLinkLocalUnicast() || !configured(root, o.Instance, a) {
			fail("local-address %s is not an address of this router in %s", a, where)
		}
	}
}

// configured tells whether an interface of the instance has the address.
func configured(root *config.Node, instance string, a netip.Addr) bool {
	for _, i := range List(root) {
		if vrf.Of(root, i.Name) != instance {
			continue
		}
		if hasAddress(i, a) {
			return true
		}
	}
	return false
}

func hasAddress(i Interface, a netip.Addr) bool {
	for _, f := range i.Entries("family") {
		for _, e := range f.Entries("address") {
			if netip.MustParsePrefix(e.Key).Addr() == a {
				return true
			}
		}
	}
	return false
}

// startOuters adds what the packets of tunnels need to use their instances,
// before the tunnels change.
func (f Feature) startOuters(c *config.Node) error {
	marks := instanceMarks(c)
	err := f.routeMarks(marks, false)
	if len(marks) > 0 {
		err = errors.Join(err, f.Net.ReceiveFromInstances(true))
	}
	return err
}

// finishOuters removes what is obsolete. Routing rules only go if all tunnels
// have changed, or their packets would leave through the default instance.
func (f Feature) finishOuters(c *config.Node, prune bool) error {
	marks := instanceMarks(c)
	err := f.routeMarks(marks, prune)
	if len(marks) == 0 {
		err = errors.Join(err, f.Net.ReceiveFromInstances(false))
	}
	return err
}

func (f Feature) routeMarks(marks map[uint32]string, prune bool) error {
	if err := f.Net.RouteMarks(marks, prune); err != nil {
		return fmt.Errorf("rules for the packets of tunnels: %w", err)
	}
	return nil
}

// instanceMarks are the marks of packets that do not use the default instance.
func instanceMarks(c *config.Node) map[uint32]string {
	marks := map[uint32]string{}
	for _, o := range Outers(c) {
		if o.Instance != "" {
			marks[o.Mark()] = o.Instance
		}
	}
	return marks
}
