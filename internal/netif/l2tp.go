package netif

import (
	"cmp"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"regexp"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/vrf"
)

// L2TP is the kind of interfaces that carry ethernet frames over L2TPv3.
const L2TP = "l2tp"

// L2TPTunnel is what the sessions of a tunnel have in common.
type L2TPTunnel struct {
	Encapsulation string     `json:"encapsulation"` // OverIP or OverUDP
	Local         netip.Addr `json:"local"`
	Remote        netip.Addr `json:"remote"`
	LocalPort     uint16     `json:"local_port,omitempty"` // UDP only
	RemotePort    uint16     `json:"remote_port,omitempty"`
	Instance      string     `json:"instance,omitempty"` // of the packets that carry it
	ID            uint32     `json:"tunnel_id"`
	RemoteID      uint32     `json:"remote_tunnel_id"`
}

// What carries L2TP.
const (
	OverIP  = "ip"
	OverUDP = "udp"
)

// L2TPSession describes an interface of this kind.
type L2TPSession struct {
	L2TPTunnel
	SessionID       uint32 `json:"session_id"` // in packets that arrive
	RemoteSessionID uint32 `json:"remote_session_id"`
	Sublayer        bool   `json:"l2_specific_sublayer"`
	// Hexadecimal numbers, in packets that arrive and that are sent.
	Cookie       string `json:"-"`
	RemoteCookie string `json:"-"`
}

// MAC returns an address that stays the same if the interface is created again. The
// other end has another one.
func (s L2TPSession) MAC() string {
	h := fnv.New64a()
	_, _ = fmt.Fprint(h, s.Local, s.Remote, s.Instance, s.ID, s.SessionID)
	mac := net.HardwareAddr(h.Sum(nil)[:6])
	mac[0] = mac[0]&^1 | 2 // of one card, and made up
	return mac.String()
}

// Commands and attributes of the kernel, see linux/l2tp.h.
const (
	l2tpCreateTunnel  = 1
	l2tpCreateSession = 5
	l2tpDeleteSession = 6

	l2tpKind          = 1
	l2tpEncapsulation = 2
	l2tpSublayer      = 5
	l2tpVersion       = 7
	l2tpName          = 8
	l2tpTunnel        = 9
	l2tpRemoteTunnel  = 10
	l2tpSession       = 11
	l2tpRemoteSession = 12
	l2tpSentCookie    = 15
	l2tpCookie        = 16
	l2tpSocket        = 23

	l2tpEthernet = 5
	protoL2TP    = 115
)

// The names that such interfaces have here.
var l2tpNames = regexp.MustCompile(`^l2tp[1-9][0-9]*$`)

// l2tp are the sessions of this process, by the names of their interfaces. The kernel ends
// them together with their sockets, so there are none that the process does not know.
var l2tp = struct {
	changing   sync.Mutex // one at a time, and some take a while
	sync.Mutex            // for the maps; who changes them may read them without
	sessions   map[string]L2TPSession
	tunnels    map[L2TPTunnel]l2tpCarrier
}{sessions: map[string]L2TPSession{}, tunnels: map[L2TPTunnel]l2tpCarrier{}}

// l2tpCarrier is the socket of a tunnel.
type l2tpCarrier struct {
	socket int
	device int // of its instance, 0 for the default one
}

// CreateL2TP implements Backend. Sessions with the same tunnel share it.
func (Kernel) CreateL2TP(name string, s L2TPSession) error {
	if !l2tpNames.MatchString(name) {
		return fmt.Errorf("%q cannot be the name of an L2TP interface", name)
	}
	l2tp.changing.Lock()
	defer l2tp.changing.Unlock()
	family, err := netlink.GenlFamilyGet("l2tp")
	if errors.Is(err, unix.ENOENT) {
		return errors.New("the kernel has no support for L2TP, modules l2tp_eth, l2tp_ip and l2tp_ip6")
	}
	if err != nil {
		return err
	}
	if _, ok := l2tp.sessions[name]; ok { // somebody else has removed the interface
		if err := endL2TP(name); err != nil {
			return err
		}
	}
	c, shared := l2tp.tunnels[s.L2TPTunnel]
	if !shared {
		if c, err = openL2TP(s.L2TPTunnel); err != nil {
			return err
		}
		encapsulation := uint16(0)
		if s.Encapsulation == OverIP {
			encapsulation = 1
		}
		err = settle(unix.EEXIST, func() error { // the kernel removes the last one later
			return callL2TP(family.ID, l2tpCreateTunnel, nl.NewRtAttr(l2tpTunnel, nl.Uint32Attr(s.ID)),
				nl.NewRtAttr(l2tpRemoteTunnel, nl.Uint32Attr(s.RemoteID)), nl.NewRtAttr(l2tpVersion, nl.Uint8Attr(3)),
				nl.NewRtAttr(l2tpEncapsulation, nl.Uint16Attr(encapsulation)), nl.NewRtAttr(l2tpSocket, nl.Uint32Attr(uint32(c.socket))))
		})
		if err != nil {
			_ = unix.Close(c.socket)
			return fmt.Errorf("tunnel %d: %w", s.ID, err)
		}
		l2tp.Lock()
		l2tp.tunnels[s.L2TPTunnel] = c
		l2tp.Unlock()
	}
	sublayer := uint8(0)
	if s.Sublayer {
		sublayer = 1
	}
	attrs := []*nl.RtAttr{
		nl.NewRtAttr(l2tpTunnel, nl.Uint32Attr(s.ID)), nl.NewRtAttr(l2tpSession, nl.Uint32Attr(s.SessionID)),
		nl.NewRtAttr(l2tpRemoteSession, nl.Uint32Attr(s.RemoteSessionID)), nl.NewRtAttr(l2tpKind, nl.Uint16Attr(l2tpEthernet)),
		nl.NewRtAttr(l2tpSublayer, nl.Uint8Attr(sublayer)), nl.NewRtAttr(l2tpName, nl.ZeroTerminated(name)),
	}
	for attr, cookie := range map[int]string{l2tpCookie: s.Cookie, l2tpSentCookie: s.RemoteCookie} {
		b, err := hex.DecodeString(cookie)
		if err != nil {
			return errors.New("a cookie is not a hexadecimal number")
		}
		if len(b) > 0 {
			attrs = append(attrs, nl.NewRtAttr(attr, b))
		}
	}
	if err := settle(unix.EEXIST, func() error { return callL2TP(family.ID, l2tpCreateSession, attrs...) }); err != nil {
		return errors.Join(fmt.Errorf("session %d: %w", s.SessionID, err), closeUnused(s.L2TPTunnel))
	}
	l2tp.Lock()
	l2tp.sessions[name] = s
	l2tp.Unlock()
	return nil
}

// endL2TP removes an interface, and its tunnel if it was the last one in it. These
// interfaces do not go away like others.
func endL2TP(name string) error {
	s, ok := l2tp.sessions[name]
	if !ok {
		return fmt.Errorf("%s: %w", name, unix.ENODEV)
	}
	family, err := netlink.GenlFamilyGet("l2tp")
	if err != nil {
		return err
	}
	err = callL2TP(family.ID, l2tpDeleteSession, nl.NewRtAttr(l2tpTunnel, nl.Uint32Attr(s.ID)), nl.NewRtAttr(l2tpSession, nl.Uint32Attr(s.SessionID)))
	if err != nil && !errors.Is(err, unix.ENODEV) && !errors.Is(err, unix.ENOENT) {
		return err
	}
	l2tp.Lock()
	delete(l2tp.sessions, name)
	l2tp.Unlock()
	err = closeUnused(s.L2TPTunnel)
	// The name is free a moment later.
	return errors.Join(err, settle(unix.EEXIST, func() error {
		if _, err := net.InterfaceByName(name); err == nil {
			return unix.EEXIST
		}
		return nil
	}))
}

// closeUnused removes a tunnel without sessions.
func closeUnused(t L2TPTunnel) error {
	for _, s := range l2tp.sessions {
		if s.L2TPTunnel == t {
			return nil
		}
	}
	c, ok := l2tp.tunnels[t]
	if !ok {
		return nil
	}
	l2tp.Lock()
	delete(l2tp.tunnels, t)
	l2tp.Unlock()
	return unix.Close(c.socket) // the kernel does the rest
}

// l2tpOf returns the session of an interface, or nil if it is not one of this process.
func l2tpOf(name string) *L2TPSession {
	l2tp.Lock()
	defer l2tp.Unlock()
	s, ok := l2tp.sessions[name]
	if !ok {
		return nil
	}
	if d := l2tp.tunnels[s.L2TPTunnel].device; d != 0 {
		if i, err := net.InterfaceByName(vrf.Device(s.Instance)); err != nil || i.Index != d {
			s.Instance = "?" // it is gone, so this tunnel has to be made again
		}
	}
	return &s
}

func callL2TP(family uint16, command uint8, attrs ...*nl.RtAttr) error {
	req := nl.NewNetlinkRequest(int(family), unix.NLM_F_ACK)
	req.AddData(&nl.Genlmsg{Command: command, Version: 1})
	for _, a := range attrs {
		req.AddData(a)
	}
	_, err := req.Execute(unix.NETLINK_GENERIC, 0)
	return err
}

// settle repeats f for a while if it fails with this error.
func settle(passing error, f func() error) (err error) {
	for range 60 {
		if err = f(); !errors.Is(err, passing) {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return err
}

const (
	// connectMark is on no packet, only on sockets while they connect.
	connectMark  = 0x2c5f1d31
	connectRule  = markRule - 1
	connectTable = 4278198273 // next to lastResort, out of the way of instances
)

// openL2TP makes the socket of a tunnel. The kernel could do so itself, but only in the
// default instance, and only while there is a route to the other end. At boot, there is
// none before BGP or DHCP have found one. So the socket connects by means of a route of its
// own, which also sets the source address. Afterwards its packets use the real routes, as
// soon as there are any.
func openL2TP(t L2TPTunnel) (c l2tpCarrier, err error) {
	device := "lo"
	if t.Instance != "" {
		device = vrf.Device(t.Instance)
	}
	l, err := netlink.LinkByName(device)
	if err != nil {
		return c, fmt.Errorf("routing instance %s: %w", cmp.Or(t.Instance, "default"), err)
	}
	family, domain := netlink.FAMILY_V4, unix.AF_INET
	if t.Local.Is6() {
		family, domain = netlink.FAMILY_V6, unix.AF_INET6
	}
	protocol := protoL2TP
	if t.Encapsulation == OverUDP {
		protocol = unix.IPPROTO_UDP
	}
	c.socket, err = unix.Socket(domain, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, protocol)
	if errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.ESOCKTNOSUPPORT) {
		return c, fmt.Errorf("the kernel has no support for L2TP over IP, module %s: %w", map[bool]string{true: "l2tp_ip", false: "l2tp_ip6"}[t.Local.Is4()], err)
	}
	if err != nil {
		return c, err
	}
	defer func() {
		if err != nil {
			_ = unix.Close(c.socket)
		}
	}()
	if t.Instance != "" {
		c.device = l.Attrs().Index
		if err := unix.BindToDevice(c.socket, device); err != nil {
			return c, err
		}
	}
	// Several tunnels may have the same port, as long as their other ends differ.
	if err := unix.SetsockoptInt(c.socket, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		return c, err
	}

	rule := netlink.NewRule()
	rule.Family, rule.Priority, rule.Mark, rule.Table = family, connectRule, connectMark, connectTable
	route := func(to netip.Addr) *netlink.Route {
		n := toIPNet(netip.PrefixFrom(to, to.BitLen()))
		return &netlink.Route{LinkIndex: l.Attrs().Index, Dst: &n, Src: t.Local.AsSlice(), Table: connectTable, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST}
	}
	routes := []*netlink.Route{route(t.Remote)}
	if t.Local.Is4() { // it has to be local in this table
		routes = []*netlink.Route{route(t.Local), route(t.Remote)}
	}
	defer func() {
		err = errors.Join(err, netlink.RuleDel(rule))
		for _, r := range routes {
			if gone := netlink.RouteDel(r); gone != nil && !errors.Is(gone, unix.ESRCH) {
				err = errors.Join(err, gone)
			}
		}
	}()
	if err := netlink.RuleAdd(rule); err != nil && !errors.Is(err, unix.EEXIST) {
		return c, err
	}
	for _, r := range routes {
		// IPv6 addresses take a moment until they can be used.
		if err := settle(unix.EINVAL, func() error { return netlink.RouteReplace(r) }); err != nil {
			return c, fmt.Errorf("local address %s: %w", t.Local, err)
		}
	}
	if err := unix.SetsockoptInt(c.socket, unix.SOL_SOCKET, unix.SO_MARK, connectMark); err != nil {
		return c, err
	}
	any, remote := t.ends()
	if err := unix.Bind(c.socket, any); err != nil {
		return c, fmt.Errorf("local port %d: %w", t.LocalPort, err)
	}
	if err := unix.Connect(c.socket, remote); err != nil {
		return c, fmt.Errorf("connect to %s: %w", t.Remote, err)
	}
	return c, unix.SetsockoptInt(c.socket, unix.SOL_SOCKET, unix.SO_MARK, 0)
}

// ends returns the addresses to bind and to connect to.
func (t L2TPTunnel) ends() (own, remote unix.Sockaddr) {
	over4 := t.Remote.Is4()
	switch {
	case t.Encapsulation == OverUDP && over4:
		return &unix.SockaddrInet4{Port: int(t.LocalPort)}, &unix.SockaddrInet4{Port: int(t.RemotePort), Addr: t.Remote.As4()}
	case t.Encapsulation == OverUDP:
		return &unix.SockaddrInet6{Port: int(t.LocalPort)}, &unix.SockaddrInet6{Port: int(t.RemotePort), Addr: t.Remote.As16()}
	case over4:
		return &unix.SockaddrL2TPIP{ConnId: t.ID}, &unix.SockaddrL2TPIP{ConnId: t.RemoteID, Addr: t.Remote.As4()}
	}
	return &unix.SockaddrL2TPIP6{ConnId: t.ID}, &unix.SockaddrL2TPIP6{ConnId: t.RemoteID, Addr: t.Remote.As16()}
}
