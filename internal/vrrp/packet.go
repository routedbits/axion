package vrrp

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
)

// protocol is that of IP.
const protocol = 112

// Everybody who takes part listens to these.
var (
	group4 = netip.MustParseAddr("224.0.0.18")
	group6 = netip.MustParseAddr("ff02::12")
)

var (
	errPacket   = errors.New("not a valid VRRP packet")
	errVersion  = errors.New("another version of VRRP, only version 3 is supported")
	errChecksum = errors.New("wrong checksum")
)

// advertisement is what the active router sends, RFC 9568 section 5.
type advertisement struct {
	id        uint8
	priority  uint8 // 0 if it gives up
	interval  time.Duration
	addresses []netip.Addr
}

const (
	headerSize   = 8
	maxAddresses = 16
	centisecond  = 10 * time.Millisecond
	// maxInterval fits into 12 bits.
	maxInterval = 4095 * centisecond
)

// bytes writes the packet with its checksum.
func (a advertisement) bytes(from netip.Addr) []byte {
	b := []byte{3<<4 | 1, a.id, a.priority, byte(len(a.addresses))}
	b = binary.BigEndian.AppendUint16(b, uint16(a.interval/centisecond))
	b = append(b, 0, 0)
	for _, x := range a.addresses {
		b = append(b, x.AsSlice()...)
	}
	// RFC 5798 was not clear about IPv4 here, and RFC 9568 says that it has no pseudo header.
	// Most others have one, and accept both.
	binary.BigEndian.PutUint16(b[6:], ^sum(b, pseudo(from, len(b))))
	return b
}

// parse reads a packet, which may come from anybody in the network.
func parse(b []byte, from netip.Addr) (a advertisement, err error) {
	if len(b) < headerSize {
		return a, errPacket
	}
	if b[0]>>4 != 3 {
		return a, errVersion
	}
	size := len(from.AsSlice())
	n := int(b[3])
	if b[0]&0xf != 1 || b[1] == 0 || n == 0 || len(b) < headerSize+n*size {
		return a, errPacket
	}
	b = b[:headerSize+n*size]
	if sum(b, pseudo(from, len(b))) != 0xffff && (from.Is6() || sum(b, 0) != 0xffff) {
		return a, errChecksum
	}
	a = advertisement{id: b[1], priority: b[2], interval: time.Duration(binary.BigEndian.Uint16(b[4:])&0xfff) * centisecond}
	if a.interval == 0 {
		return a, errPacket // we would never wait for it
	}
	for i := range min(n, maxAddresses) {
		x, _ := netip.AddrFromSlice(b[headerSize+i*size:][:size])
		a.addresses = append(a.addresses, x)
	}
	return a, nil
}

// pseudo adds up the header that is only for the checksum.
func pseudo(from netip.Addr, size int) uint32 {
	to := group4
	if from.Is6() {
		to = group6
	}
	b := append(from.AsSlice(), to.AsSlice()...)
	return uint32(sum(b, uint32(size)+protocol))
}

// sum is the one's complement sum of the Internet checksum.
func sum(b []byte, start uint32) uint16 {
	s := start
	for ; len(b) > 1; b = b[2:] {
		s += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	for s > 0xffff {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}
