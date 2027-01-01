package vrrp

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
)

// frame is an IP or ARP packet and where it goes.
type frame struct {
	to        net.HardwareAddr
	ethertype uint16
	payload   []byte
}

const (
	typeIPv4 = 0x0800
	typeARP  = 0x0806
	typeIPv6 = 0x86dd
	icmpv6   = 58
	// hops tells others that a packet comes from their own network, as routers lower it.
	hops = 255
)

var (
	everybody = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	allNodes  = netip.MustParseAddr("ff02::1")
)

// packet puts an IP header in front of an advertisement.
func packet(from netip.Addr, b []byte) frame {
	if from.Is6() {
		return frame{net.HardwareAddr{0x33, 0x33, 0, 0, 0, 0x12}, typeIPv6, ipv6(from, group6, protocol, b)}
	}
	h := make([]byte, 20, 20+len(b))
	h[0], h[1] = 0x45, 0xc0 // network control, like BGP
	binary.BigEndian.PutUint16(h[2:], uint16(20+len(b)))
	h[6] = 0x40 // do not fragment
	h[8], h[9] = hops, protocol
	copy(h[12:], from.AsSlice())
	copy(h[16:], group4.AsSlice())
	binary.BigEndian.PutUint16(h[10:], ^sum(h, 0))
	return frame{net.HardwareAddr{1, 0, 0x5e, 0, 0, 0x12}, typeIPv4, append(h, b...)}
}

func ipv6(from, to netip.Addr, next byte, b []byte) []byte {
	h := make([]byte, 40, 40+len(b))
	h[0], h[1] = 0x6c, 0 // network control
	binary.BigEndian.PutUint16(h[4:], uint16(len(b)))
	h[6], h[7] = next, hops
	copy(h[8:], from.AsSlice())
	copy(h[24:], to.AsSlice())
	return append(h, b...)
}

// claim tells everybody in the network that this router has an address now.
func claim(a netip.Addr, mac net.HardwareAddr) frame {
	if a.Is4() {
		b := []byte{0, 1, 8, 0, 6, 4, 0, 1} // who has it?
		b = append(append(b, mac...), a.AsSlice()...)
		b = append(append(b, 0, 0, 0, 0, 0, 0), a.AsSlice()...)
		return frame{everybody, typeARP, b}
	}
	b := []byte{136, 0, 0, 0, 0xa0, 0, 0, 0} // from a router, and it replaces what was known
	b = append(append(b, a.AsSlice()...), 2, 1)
	b = append(b, mac...)
	pseudo := append(a.AsSlice(), allNodes.AsSlice()...)
	binary.BigEndian.PutUint16(b[2:], ^sum(b, uint32(sum(pseudo, uint32(len(b))+icmpv6))))
	return frame{net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}, typeIPv6, ipv6(a, allNodes, icmpv6, b)}
}

var errHeader = errors.New("not a valid IP header")

// content returns what is in an IP packet to the group, and who has sent it.
func content(b []byte, v6 bool) (from netip.Addr, payload []byte, err error) {
	if v6 {
		if len(b) < 40 || b[0]>>4 != 6 || b[6] != protocol || b[7] != hops || [16]byte(b[24:40]) != group6.As16() {
			return from, nil, errHeader
		}
		size := int(binary.BigEndian.Uint16(b[4:]))
		from = netip.AddrFrom16([16]byte(b[8:24]))
		if len(b) < 40+size || !from.IsLinkLocalUnicast() {
			return from, nil, errHeader
		}
		return from, b[40 : 40+size], nil
	}
	if len(b) < 20 || b[0]>>4 != 4 || b[8] != hops || b[9] != protocol || [4]byte(b[16:20]) != group4.As4() {
		return from, nil, errHeader
	}
	header, size := int(b[0]&0xf)*4, int(binary.BigEndian.Uint16(b[2:]))
	if header < 20 || size < header || len(b) < size || binary.BigEndian.Uint16(b[6:])&0x3fff != 0 || sum(b[:header], 0) != 0xffff {
		return from, nil, errHeader
	}
	from = netip.AddrFrom4([4]byte(b[12:16]))
	if !from.IsGlobalUnicast() && !from.IsLinkLocalUnicast() {
		return from, nil, errHeader
	}
	return from, b[header:size], nil
}
