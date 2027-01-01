package testutil

import (
	"encoding/binary"
	"net"
	"net/netip"
)

// Frame returns a UDP packet as it is on a cable, for tests that send what no socket would.
func Frame(to net.HardwareAddr, source, destination netip.AddrPort, payload []byte) []byte {
	kind, size := uint16(0x86dd), uint16(8+len(payload)) //nolint:gosec // tests send little
	var ip []byte
	if source.Addr().Is4() {
		kind = 0x0800
		ip = binary.BigEndian.AppendUint16([]byte{0x45, 0}, 20+size)
		ip = append(ip, 0, 0, 0, 0, 64, 17, 0, 0)
	} else {
		ip = binary.BigEndian.AppendUint16([]byte{0x60, 0, 0, 0}, size)
		ip = append(ip, 17, 64)
	}
	addresses := append(source.Addr().AsSlice(), destination.Addr().AsSlice()...)
	ip = append(ip, addresses...)
	if source.Addr().Is4() {
		binary.BigEndian.PutUint16(ip[10:], checksum(ip))
	}
	udp := binary.BigEndian.AppendUint16(nil, source.Port())
	udp = binary.BigEndian.AppendUint16(udp, destination.Port())
	udp = append(binary.BigEndian.AppendUint16(udp, size), 0, 0)
	udp = append(udp, payload...)
	pseudo := binary.BigEndian.AppendUint16(addresses, 17)
	binary.BigEndian.PutUint16(udp[6:], checksum(append(binary.BigEndian.AppendUint16(pseudo, size), udp...)))

	frame := append([]byte{}, to...)
	frame = append(frame, 2, 0, 0, 0, 0, 1) // a sender that does not exist
	return append(append(binary.BigEndian.AppendUint16(frame, kind), ip...), udp...)
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i, x := range b {
		if i%2 == 0 {
			sum += uint32(x) << 8
		} else {
			sum += uint32(x)
		}
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum) //nolint:gosec // it fits, see above
}
