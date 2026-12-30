package netif

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Kernel is the Backend for the running system.
type Kernel struct{}

// Links implements Backend. The loopback interface is not listed.
func (Kernel) Links() ([]Link, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	var out []Link
	for _, l := range links {
		a := l.Attrs()
		if a.Flags&net.FlagLoopback != 0 {
			continue
		}
		link := Link{
			Name: a.Name, Kind: kind(l), Up: a.Flags&net.FlagUp != 0, MTU: a.MTU, MAC: a.HardwareAddr.String(),
			Carrier:   a.RawFlags&unix.IFF_LOWER_UP != 0 && a.RawFlags&unix.IFF_RUNNING != 0,
			Addresses: []netip.Prefix{},
		}
		if s := a.Statistics; s != nil {
			link.RxBytes, link.TxBytes = s.RxBytes, s.TxBytes
			link.RxPackets, link.TxPackets = s.RxPackets, s.TxPackets
			link.RxErrors, link.TxErrors = s.RxErrors, s.TxErrors
		}
		addrs, err := netlink.AddrList(l, netlink.FAMILY_ALL)
		if err != nil {
			return nil, fmt.Errorf("list addresses of %s: %w", a.Name, err)
		}
		for _, ad := range addrs {
			link.Addresses = append(link.Addresses, toPrefix(*ad.IPNet))
		}
		out = append(out, link)
	}
	return out, nil
}

func kind(l netlink.Link) string {
	switch l.Type() {
	case Dummy, WireGuard:
		return l.Type()
	}
	return Ethernet
}

func toPrefix(n net.IPNet) netip.Prefix {
	a, _ := netip.AddrFromSlice(n.IP)
	ones, _ := n.Mask.Size()
	return netip.PrefixFrom(a.Unmap(), ones)
}

func toIPNet(p netip.Prefix) net.IPNet {
	return net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

// Create implements Backend.
func (Kernel) Create(name, kind string) error {
	a := netlink.NewLinkAttrs()
	a.Name = name
	switch kind {
	case Dummy:
		return netlink.LinkAdd(&netlink.Dummy{LinkAttrs: a})
	case WireGuard:
		return netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: a})
	}
	return fmt.Errorf("cannot create interfaces of kind %q", kind)
}

func withLink(name string, f func(netlink.Link) error) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	return f(l)
}

// Delete implements Backend.
func (Kernel) Delete(name string) error { return withLink(name, netlink.LinkDel) }

// SetMTU implements Backend.
func (Kernel) SetMTU(name string, mtu int) error {
	return withLink(name, func(l netlink.Link) error { return netlink.LinkSetMTU(l, mtu) })
}

// SetUp implements Backend.
func (Kernel) SetUp(name string, up bool) error {
	if up {
		return withLink(name, netlink.LinkSetUp)
	}
	return withLink(name, netlink.LinkSetDown)
}

// AddAddress implements Backend.
func (Kernel) AddAddress(name string, a netip.Prefix) error {
	return withLink(name, func(l netlink.Link) error {
		n := toIPNet(a)
		addr := &netlink.Addr{IPNet: &n}
		if a.Addr().Is6() {
			// A router must not lose its addresses to a transient duplicate,
			// and BGP must be able to bind to them immediately.
			addr.Flags = unix.IFA_F_NODAD
		}
		return netlink.AddrReplace(l, addr)
	})
}

// DelAddress implements Backend.
func (Kernel) DelAddress(name string, a netip.Prefix) error {
	return withLink(name, func(l netlink.Link) error {
		n := toIPNet(a)
		err := netlink.AddrDel(l, &netlink.Addr{IPNet: &n})
		if errors.Is(err, unix.EADDRNOTAVAIL) {
			return nil // went away together with its primary address
		}
		return err
	})
}

// SetTunnel implements Backend. Peers that stay keep their session.
func (Kernel) SetTunnel(name string, t Tunnel) error {
	c, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	dev, err := c.Device(name)
	if err != nil {
		return err
	}
	cfg, err := tunnelConfig(t, dev.Peers)
	if err != nil {
		return err
	}
	return c.ConfigureDevice(name, cfg)
}

func tunnelConfig(t Tunnel, current []wgtypes.Peer) (wgtypes.Config, error) {
	key, err := wgtypes.ParseKey(t.PrivateKey)
	if err != nil {
		return wgtypes.Config{}, err
	}
	cfg := wgtypes.Config{PrivateKey: &key}
	if t.ListenPort != 0 {
		cfg.ListenPort = &t.ListenPort
	}
	wanted := map[wgtypes.Key]bool{}
	for _, p := range t.Peers {
		pub, err := wgtypes.ParseKey(p.PublicKey)
		if err != nil {
			return cfg, err
		}
		// The zero key means "no preshared key" and clears an old one.
		var psk wgtypes.Key
		if p.PresharedKey != "" {
			if psk, err = wgtypes.ParseKey(p.PresharedKey); err != nil {
				return cfg, err
			}
		}
		pc := wgtypes.PeerConfig{
			PublicKey: pub, PresharedKey: &psk, ReplaceAllowedIPs: true, PersistentKeepaliveInterval: &p.Keepalive,
		}
		if p.Endpoint.IsValid() {
			pc.Endpoint = net.UDPAddrFromAddrPort(p.Endpoint)
		}
		for _, a := range p.AllowedIPs {
			pc.AllowedIPs = append(pc.AllowedIPs, toIPNet(a))
		}
		wanted[pub] = true
		cfg.Peers = append(cfg.Peers, pc)
	}
	for _, p := range current {
		if !wanted[p.PublicKey] {
			cfg.Peers = append(cfg.Peers, wgtypes.PeerConfig{PublicKey: p.PublicKey, Remove: true})
		}
	}
	return cfg, nil
}

// Tunnels implements Backend.
func (Kernel) Tunnels() ([]TunnelStatus, error) {
	out := []TunnelStatus{}
	c, err := wgctrl.New()
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	devs, err := c.Devices()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, d := range devs {
		s := TunnelStatus{Name: d.Name, PublicKey: d.PublicKey.String(), ListenPort: d.ListenPort, Peers: []PeerStatus{}}
		for _, p := range d.Peers {
			s.Peers = append(s.Peers, peerStatus(p))
		}
		out = append(out, s)
	}
	return out, nil
}

func peerStatus(p wgtypes.Peer) PeerStatus {
	s := PeerStatus{
		PublicKey: p.PublicKey.String(), LastHandshake: p.LastHandshakeTime,
		RxBytes: p.ReceiveBytes, TxBytes: p.TransmitBytes, AllowedIPs: []netip.Prefix{},
	}
	if p.LastHandshakeTime.Unix() <= 0 {
		s.LastHandshake = time.Time{}
	}
	if p.Endpoint != nil {
		s.Endpoint = p.Endpoint.String()
	}
	for _, a := range p.AllowedIPs {
		s.AllowedIPs = append(s.AllowedIPs, toPrefix(a))
	}
	return s
}

// GenerateKey returns a new WireGuard key pair.
func GenerateKey() (private, public string, err error) {
	k, err := wgtypes.GeneratePrivateKey()
	return k.String(), k.PublicKey().String(), err
}
