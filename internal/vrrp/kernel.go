package vrrp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Kernel implements Net. It works with whole frames, below the firewall: who takes part is
// known from the configuration, and a filter that forgets this protocol would make two
// routers active.
type Kernel struct{}

// Links implements Net.
func (Kernel) Links(names []string) (map[string]*Link, error) {
	links, indexes := map[string]*Link{}, map[int]*Link{}
	for _, name := range names {
		l, err := netlink.LinkByName(name)
		if errors.As(err, new(netlink.LinkNotFoundError)) {
			continue
		}
		if err != nil {
			return nil, err
		}
		at := l.Attrs()
		links[name] = &Link{Index: at.Index, MAC: at.HardwareAddr, Running: at.RawFlags&unix.IFF_RUNNING != 0 && len(at.HardwareAddr) == 6}
		indexes[at.Index] = links[name]
	}
	addrs, err := netlink.AddrList(nil, netlink.FAMILY_ALL)
	// Something has changed an address meanwhile, and the list may be incomplete.
	for range 10 {
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
		addrs, err = netlink.AddrList(nil, netlink.FAMILY_ALL)
	}
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		out := indexes[a.LinkIndex]
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok || out == nil {
			continue
		}
		bits, _ := a.Mask.Size()
		out.Addresses = append(out.Addresses, Address{netip.PrefixFrom(ip.Unmap(), bits), a.Flags&unix.IFA_F_PERMANENT == 0})
	}
	return links, nil
}

func address(a netip.Addr) *netlink.Addr {
	return &netlink.Addr{IPNet: &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(a.BitLen(), a.BitLen())}}
}

// SetAddress implements Net.
func (Kernel) SetAddress(index int, a netip.Addr, lifetime time.Duration) error {
	x := address(a)
	// It is never preferred: the router itself speaks from its own one.
	x.ValidLft = int((lifetime + time.Second - 1) / time.Second)
	if a.Is6() {
		x.Flags = unix.IFA_F_NODAD // the protocol has found out already
	}
	return netlink.AddrReplace(at(index), x)
}

// DeleteAddress implements Net.
func (Kernel) DeleteAddress(index int, a netip.Addr) error {
	err := netlink.AddrDel(at(index), address(a))
	if errors.Is(err, unix.EADDRNOTAVAIL) || errors.Is(err, unix.ENODEV) || errors.Is(err, unix.ENXIO) {
		return nil
	}
	return err
}

func at(index int) netlink.Link {
	return &netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: index}}
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// Send implements Net.
func (Kernel) Send(index int, p frame) error {
	// It only receives once it is bound to a type of frames.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open a socket: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	to := &unix.SockaddrLinklayer{Protocol: htons(p.ethertype), Ifindex: index, Halen: 6}
	copy(to.Addr[:], p.to)
	return unix.Sendto(fd, p.payload, unix.MSG_DONTWAIT, to)
}

// maxPackets in a second of one interface. What comes above that is lost.
const maxPackets = 500

// Listen implements Net.
func (Kernel) Listen(ctx context.Context, index int, v6 bool, ready func(), hear func(netip.Addr, []byte)) error {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open a socket: %w", err)
	}
	file := os.NewFile(uintptr(fd), "vrrp")
	defer func() { _ = file.Close() }()
	if err := listen(fd, index, v6); err != nil {
		return err
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return err
	}
	if v6 {
		member, err := join(index)
		if err != nil {
			return err
		}
		defer func() { _ = unix.Close(member) }()
	}
	defer context.AfterFunc(ctx, func() { _ = file.Close() })()
	ready()
	buf := make([]byte, 1600)
	second, packets := time.Now(), 0
	for {
		n, err := receive(raw, buf)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
		if from, b, err := content(buf[:n], v6); err == nil {
			hear(from, b)
		}
		if now := time.Now(); now.Sub(second) >= time.Second {
			second, packets = now, 0
		} else if packets++; packets >= maxPackets {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(second.Add(time.Second).Sub(now)):
			}
		}
	}
}

// listen prepares a socket to receive what others send to the group.
func listen(fd, index int, v6 bool) error {
	// The filter comes first, so that nothing gets past it. content checks the rest.
	where, ethertype, mac := uint32(9), uint16(typeIPv4), []byte{1, 0, 0x5e, 0, 0, 0x12}
	if v6 {
		where, ethertype, mac = 6, typeIPv6, []byte{0x33, 0x33, 0, 0, 0, 0x12}
	}
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: where},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: protocol},
		{Code: unix.BPF_RET, K: 0xffff},
		{Code: unix.BPF_RET, K: 0},
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}); err != nil {
		return fmt.Errorf("filter packets: %w", err)
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 32<<10)
	m := unix.PacketMreq{Ifindex: int32(index), Type: unix.PACKET_MR_MULTICAST, Alen: 6}
	copy(m.Address[:], mac)
	if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &m); err != nil {
		return fmt.Errorf("join the group: %w", err)
	}
	return unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(ethertype), Ifindex: index})
}

// join tells switches that this router wants to hear the group. For IPv4 they know.
func join(index int) (fd int, err error) {
	fd, err = unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open a socket: %w", err)
	}
	if err := unix.SetsockoptIPv6Mreq(fd, unix.IPPROTO_IPV6, unix.IPV6_JOIN_GROUP, &unix.IPv6Mreq{Multiaddr: group6.As16(), Interface: uint32(index)}); err != nil && !errors.Is(err, unix.EADDRINUSE) {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("join the group: %w", err)
	}
	return fd, nil
}

// receive returns the length of a packet, 0 if it is not for us.
func receive(raw syscall.RawConn, b []byte) (n int, err error) {
	var failure error
	err = raw.Read(func(fd uintptr) bool {
		for {
			var from unix.Sockaddr
			n, from, failure = unix.Recvfrom(int(fd), b, 0)
			switch failure {
			case unix.EAGAIN:
				return false
			case unix.EINTR, unix.ENETDOWN: // an interface that goes down says so once, and may come back
				continue
			case nil:
				// That of a VLAN without an interface is for somebody else.
				if l, ok := from.(*unix.SockaddrLinklayer); !ok || l.Pkttype != unix.PACKET_MULTICAST {
					n = 0
				}
			}
			return true
		}
	})
	return n, errors.Join(err, failure)
}
