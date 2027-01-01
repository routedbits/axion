package interfaces

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/vrf"
)

const l2tpPort = 1701

// reserved are the ports of DHCP and BFD. The firewall keeps the port of a tunnel for it alone.
var reserved = []uint16{67, 68, 546, 547, 3784, 3785, 4784}

var (
	l2tpID = schema.Uint(1, 1<<32-1)
	cookie = schema.Func("<8 or 16 hex digits>", func(s string) (string, error) {
		if b, err := hex.DecodeString(s); err != nil || len(b) != 4 && len(b) != 8 {
			return "", fmt.Errorf("a cookie has 8 or 16 hexadecimal digits")
		}
		return strings.ToLower(s), nil
	})
)

func l2tpSchema() *schema.Node {
	id := func(name, help string) *schema.Node {
		return &schema.Node{Name: name, Help: help, Kind: schema.Leaf, Type: l2tpID, Required: true}
	}
	return &schema.Node{Name: "l2tp", Help: "L2TPv3 session that carries ethernet frames (l2tpN only)", Children: append([]*schema.Node{
		{Name: "encapsulation", Help: "What carries the tunnel: ip (protocol 115) or udp", Kind: schema.Leaf, Type: schema.Enum(netif.OverIP, netif.OverUDP), Required: true},
		{Name: "remote-address", Help: "Address of the other end", Kind: schema.Leaf, Type: schema.Address, Required: true},
		{Name: "local-port", Help: "UDP port of this router (default: 1701)", Kind: schema.Leaf, Type: schema.Uint(1, 65535)},
		{Name: "remote-port", Help: "UDP port of the other end (default: 1701)", Kind: schema.Leaf, Type: schema.Uint(1, 65535)},
		id("tunnel-id", "Number of the tunnel at this end; interfaces with the same one share the tunnel"),
		id("remote-tunnel-id", "Number of the tunnel at the other end"),
		id("session-id", "Number of the session at this end, in packets that arrive"),
		id("remote-session-id", "Number of the session at the other end, in packets that are sent"),
		{Name: "cookie", Help: "Packets that arrive must have this", Kind: schema.Leaf, Type: cookie, Secret: true},
		{Name: "remote-cookie", Help: "Sent packets have this, it is the cookie of the other end", Kind: schema.Leaf, Type: cookie, Secret: true},
		{Name: "l2-specific-sublayer", Help: "Put 4 more bytes in front of each frame, which some other ends expect", Kind: schema.Flag},
	}, outerSchema("packets that carry the tunnel")...)}
}

// Session is an L2TP interface.
type Session struct {
	Name string
	netif.L2TPSession
	Disabled bool
}

// Sessions lists the L2TP interfaces.
func Sessions(root *config.Node) (out []Session) {
	for _, i := range root.Entries("interfaces") {
		if n := i.Get("l2tp"); n.Has("remote-address") {
			out = append(out, Session{i.Key, sessionOf(root, i.Key, n), i.Has("disable")})
		}
	}
	return out
}

func sessionOf(root *config.Node, name string, n *config.Node) netif.L2TPSession {
	id := func(name string) uint32 {
		v, _ := strconv.ParseUint(n.Str(name), 10, 32) // may be missing
		return uint32(v)
	}
	o := outer(root, name, n)
	s := netif.L2TPSession{
		L2TPTunnel: netif.L2TPTunnel{Encapsulation: n.Str("encapsulation"), Instance: o.Instance, ID: id("tunnel-id"), RemoteID: id("remote-tunnel-id")},
		SessionID:  id("session-id"), RemoteSessionID: id("remote-session-id"),
		Cookie: n.Str("cookie"), RemoteCookie: n.Str("remote-cookie"), Sublayer: n.Has("l2-specific-sublayer"),
	}
	s.Remote, _ = netip.ParseAddr(n.Str("remote-address"))
	for _, a := range o.Sources {
		if a.Is4() == s.Remote.Is4() {
			s.Local = a
		}
	}
	if s.Encapsulation == netif.OverUDP {
		s.LocalPort, s.RemotePort = uint16(n.Int("local-port", l2tpPort)), uint16(n.Int("remote-port", l2tpPort))
	}
	return s
}

// l2tpMTU is what is left of an ethernet packet, with another ethernet header in it.
func l2tpMTU(i Interface) int {
	n := i.Get("l2tp")
	mtu := defaultMTU - 14 - 4 - 20
	if a, err := netip.ParseAddr(n.Str("remote-address")); err == nil && a.Is6() {
		mtu -= 20
	}
	if n.Str("encapsulation") == netif.OverUDP {
		mtu -= 8 + 4
	}
	if n.Has("l2-specific-sublayer") {
		mtu -= 4
	}
	return mtu - max(len(n.Str("cookie")), len(n.Str("remote-cookie")))/2
}

func validateL2TP(root *config.Node, i Interface, fail func(string, ...any)) {
	n := i.Get("l2tp")
	if kindOf(i.Name) != netif.L2TP {
		if n != nil {
			fail("only l2tpN interfaces can have an l2tp section")
		}
		return
	}
	if n == nil {
		fail("the l2tp section is missing")
		return
	}
	if !n.Has("remote-address") || !n.Has("encapsulation") {
		return // reported because they are mandatory
	}
	validateSource(root, i.Name, n, fail)
	s := sessionOf(root, i.Name, n)
	validateEnds(root, n, s.Instance, s.Local, s.Remote, true, fail)
	for _, name := range []string{"local-port", "remote-port"} {
		if s.Encapsulation != netif.OverUDP && n.Has(name) {
			fail("%s is only possible with encapsulation udp", name)
		}
	}
	if slices.Contains(reserved, s.LocalPort) {
		fail("local-port %d is needed for DHCP or BFD", s.LocalPort)
	}
	for _, from := range List(root) {
		// Such an address may come later than this session.
		if s.Local.IsValid() && onL2TP(from.Name) > 0 && vrf.Of(root, from.Name) == s.Instance && hasAddress(from, s.Local) {
			fail("the source address %s belongs to %s, but it has to be on an interface that is not L2TP", s.Local, from.Name)
		}
	}
	for _, o := range Outers(root) {
		if s.LocalPort != 0 && !o.Disabled && o.Port == strconv.Itoa(int(s.LocalPort)) {
			fail("local-port %d is already used by %s", s.LocalPort, o.Interface)
		}
	}
	for _, other := range Sessions(root) {
		if other.Name == i.Name {
			break
		}
		if other.SessionID == s.SessionID {
			fail("session-id %d is already used by %s, also if they are in different tunnels", s.SessionID, other.Name)
		}
		a, b := s.L2TPTunnel, other.L2TPTunnel
		ends := b // of the other one, with the numbers of this one
		ends.ID, ends.RemoteID = a.ID, a.RemoteID
		switch {
		case a == b:
			if s.RemoteSessionID == other.RemoteSessionID {
				fail("remote-session-id %d is already used by %s in the same tunnel", s.RemoteSessionID, other.Name)
			}
		case a.ID == b.ID:
			fail("the tunnel-id is that of %s, so encapsulation, addresses, ports, remote-tunnel-id and routing-instance must also be the same", other.Name)
		case a.Encapsulation == netif.OverUDP && a == ends:
			fail("the tunnel has the same addresses and ports as that of %s, which needs the same tunnel-id then", other.Name)
		}
	}
}
