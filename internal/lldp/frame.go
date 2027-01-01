package lldp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Types of the values in a frame, IEEE 802.1AB 8.4.
const (
	typeEnd = iota
	typeChassis
	typePort
	typeTTL
	typePortDescription
	typeName
	typeDescription
	typeCapabilities
	typeManagement
)

const (
	maxText      = 255
	maxAddresses = 4 // of one neighbor
)

var errFrame = errors.New("not a valid LLDP frame")

// frame is what one neighbor says.
type frame struct {
	Neighbor
	id  string // chassis and port as they were sent
	ttl time.Duration
}

// parse reads the content of a frame, which may come from anybody on the cable.
func parse(b []byte) (f frame, err error) {
	for i := 0; ; i++ {
		if len(b) < 2 {
			if i >= typeTTL && len(b) == 0 {
				return f, nil // some leave out the end
			}
			return f, errFrame
		}
		head := binary.BigEndian.Uint16(b)
		kind, size := int(head>>9), int(head&0x1ff)
		if b = b[2:]; len(b) < size {
			return f, errFrame
		}
		v := b[:size]
		b = b[size:]
		// The first three have to be there, once and in this order.
		if i < typeTTL && kind != i+1 || i >= typeTTL && kind >= typeChassis && kind <= typeTTL {
			return f, errFrame
		}
		switch kind {
		case typeEnd:
			return f, nil
		case typeChassis, typePort:
			if size < 2 || size > 256 {
				return f, errFrame
			}
			f.id += fmt.Sprintf("%d %x ", kind, v)
			if kind == typeChassis {
				f.Chassis = identifier(v, 4, 5)
			} else {
				f.Port = identifier(v, 3, 4)
			}
		case typeTTL:
			if size < 2 {
				return f, errFrame
			}
			f.ttl = time.Duration(binary.BigEndian.Uint16(v)) * time.Second
		case typePortDescription:
			f.PortDescription = text(v)
		case typeName:
			f.System = text(v)
		case typeDescription:
			f.Description = text(v)
		case typeManagement:
			// Length of the address with its family, then both.
			if size < 2 || int(v[0]) < 2 || int(v[0]) >= size {
				continue
			}
			if a, ok := address(v[1 : 1+int(v[0])]); ok && len(f.Addresses) < maxAddresses {
				f.Addresses = append(f.Addresses, a)
			}
		}
	}
}

// identifier shows the name of a chassis or port. mac and network are the kinds that are
// not text.
func identifier(v []byte, mac, network byte) string {
	kind, v := v[0], v[1:]
	if kind == mac && len(v) == 6 {
		return net.HardwareAddr(v).String()
	}
	if kind == network {
		if a, ok := address(v); ok {
			return a.String()
		}
	}
	return text(v)
}

// address reads a family of IANA and an address.
func address(v []byte) (netip.Addr, bool) {
	if len(v) == 5 && v[0] == 1 || len(v) == 17 && v[0] == 2 {
		return netip.AddrFromSlice(v[1:])
	}
	return netip.Addr{}, false
}

// text makes a string fit for terminals and logs. Descriptions may have several lines.
func text(v []byte) string {
	if len(v) > maxText {
		v = v[:maxText]
	}
	s := strings.Join(strings.Fields(strings.TrimRight(string(v), "\x00")), " ")
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}

// announcement is what this router says about one of its ports.
type announcement struct {
	mac         net.HardwareAddr // the same on all ports
	port        string
	ttl         time.Duration
	description string // of the port
	name        string
	system      string // description of the system
	addresses   []netip.Addr
	index       int // of the interface
}

func (a announcement) bytes() []byte {
	var b []byte
	add := func(kind int, v ...byte) {
		v = v[:min(len(v), 511)]
		b = append(binary.BigEndian.AppendUint16(b, uint16(kind<<9|len(v))), v...)
	}
	add(typeChassis, append([]byte{4}, a.mac...)...)
	add(typePort, append([]byte{5}, a.port...)...)
	add(typeTTL, binary.BigEndian.AppendUint16(nil, uint16(a.ttl/time.Second))...)
	if a.ttl > 0 {
		for _, t := range []struct {
			kind int
			text string
		}{{typePortDescription, a.description}, {typeName, a.name}, {typeDescription, a.system}} {
			if t.text != "" {
				add(t.kind, []byte(t.text)[:min(len(t.text), maxText)]...)
			}
		}
		for _, ip := range a.addresses {
			family := byte(1)
			if ip.Is6() {
				family = 2
			}
			v := append([]byte{byte(1 + len(ip.AsSlice())), family}, ip.AsSlice()...)
			v = append(v, 2) // the number is that of an interface
			add(typeManagement, append(binary.BigEndian.AppendUint32(v, uint32(a.index)), 0)...)
		}
	}
	add(typeEnd)
	return b
}
