package sflow

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// The kernel gives packets to a group of nfnetlink_log, see linux/netfilter/nfnetlink_log.h.
const (
	group      = 56
	headerSize = 128 // bytes of a packet that are looked at

	logPacket = unix.NFNL_SUBSYS_ULOG << 8
	logConfig = unix.NFNL_SUBSYS_ULOG<<8 | 1

	configCommand, configMode, configTimeout, configFlags = 1, 2, 4, 6

	attrPacket, attrIn, attrOut, attrPayload, attrPrefix, attrSequence, attrVLAN, attrEther = 1, 4, 5, 9, 10, 12, 20, 21

	hookEgress = 1 // of the family netdev
	etherSize  = 14
	tagSize    = 4
	checksum   = 4 // at the end of Ethernet frames
)

// Rules are the nftables statements that take one of rate packets. The kernel does not pass
// their length on. What a packet says about its own may be a lie, so each rule tells between
// which limits it is.
func Rules(name string, rate int) string {
	var b strings.Builder
	if rate > 1 {
		fmt.Fprintf(&b, "\t\tnumgen random mod %d != 0 accept\n", rate)
	}
	least := 0
	for next := 256; next <= 32768; next *= 2 {
		fmt.Fprintf(&b, "\t\tmeta length < %d log prefix \"%s %d %d %d\" group %d snaplen %d queue-threshold 32 accept\n", next, name, rate, least, next-1, group, headerSize)
		least = next
	}
	fmt.Fprintf(&b, "\t\tlog prefix \"%s %d %d %d\" group %d snaplen %d queue-threshold 32\n", name, rate, least, 1<<20, group, headerSize)
	return b.String()
}

// listen makes the kernel send what the rules take.
func listen() (*netlink.Conn, error) {
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return nil, err
	}
	// What does not fit is lost. This is how the load is limited.
	_ = c.SetReadBuffer(512 << 10)
	data, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: configCommand, Data: []byte{1}}, // bind
		{Type: configMode, Data: []byte{0, 0, 0, headerSize, 2, 0}},
		{Type: configTimeout, Data: []byte{0, 0, 0, 20}}, // in 1/100 seconds
		{Type: configFlags, Data: []byte{0, 1}},          // number them
	})
	if err == nil {
		_, err = c.Execute(netlink.Message{
			Header: netlink.Header{Type: logConfig, Flags: netlink.Request | netlink.Acknowledge},
			Data:   append([]byte{unix.AF_UNSPEC, 0, 0, group}, data...),
		})
	}
	if err != nil {
		_ = c.Close()
		if errors.Is(err, unix.EBUSY) || errors.Is(err, unix.EPERM) {
			return nil, fmt.Errorf("another program uses log group %d: %w", group, err)
		}
		return nil, fmt.Errorf("receive samples of the kernel: %w", err)
	}
	return c, nil
}

// receive waits for samples until the deadline.
func receive(c *netlink.Conn, until time.Time) (msgs []netlink.Message, err error) {
	if err := c.SetReadDeadline(until); err != nil {
		return nil, err
	}
	msgs, err = c.Receive()
	var timeout interface{ Timeout() bool }
	if errors.Is(err, unix.ENOBUFS) || errors.As(err, &timeout) && timeout.Timeout() {
		return nil, nil // what is lost shows in the numbers of those that follow
	}
	return msgs, err
}

// parse reads a message of the kernel. The packet in it comes from anybody. The number is nil
// for those that the kernel sends before it begins to count.
func parse(m netlink.Message) (s sample, seq *uint32, ok bool) {
	if m.Header.Type != logPacket || len(m.Data) < 4 {
		return s, nil, false
	}
	attrs, err := netlink.UnmarshalAttributes(m.Data[4:])
	if err != nil {
		return s, nil, false
	}
	var ethertype uint16
	var ether, tag, payload []byte
	for _, a := range attrs {
		d := a.Data
		switch a.Type &^ netlink.Nested {
		case attrPacket:
			if len(d) >= 3 {
				ethertype, s.out = binary.BigEndian.Uint16(d), d[2] == hookEgress
			}
		case attrIn, attrOut:
			if len(d) >= 4 {
				s.index = binary.BigEndian.Uint32(d)
			}
		case attrPayload:
			payload = d
		case attrPrefix:
			if f := strings.Fields(strings.TrimRight(string(d), "\x00")); len(f) == 4 {
				n, _ := strconv.ParseUint(f[1], 10, 32)
				s.name, s.rate = f[0], uint32(n)
				s.least, _ = strconv.Atoi(f[2])
				s.most, _ = strconv.Atoi(f[3])
			}
		case attrSequence:
			if len(d) >= 4 {
				n := binary.BigEndian.Uint32(d)
				seq = &n
			}
		case attrVLAN:
			tag = vlan(d)
		case attrEther:
			ether = d
		}
	}
	if s.rate == 0 || s.index == 0 || len(payload) == 0 {
		return s, seq, false
	}
	s.complete(ethertype, ether, tag, payload)
	return s, seq, true
}

// vlan is the tag that the network card has removed, or will add.
func vlan(b []byte) []byte {
	attrs, err := netlink.UnmarshalAttributes(b)
	if err != nil {
		return nil
	}
	tag := make([]byte, tagSize)
	for _, a := range attrs {
		if len(a.Data) >= 2 && (a.Type == 1 || a.Type == 2) {
			copy(tag[(a.Type-1)*2:], a.Data[:2])
		}
	}
	return tag
}

// complete puts the packet together as it is on the wire. Tunnels have no Ethernet header.
func (s *sample) complete(ethertype uint16, ether, tag, payload []byte) {
	whole, before := len(payload) < headerSize, 0
	if s.out { // it begins with that header
		before = min(len(ether), len(payload))
		payload = payload[before:]
	}
	if n := len(ether); n >= etherSize {
		ethertype = binary.BigEndian.Uint16(ether[n-2:])
		s.protocol, s.stripped = protoEthernet, checksum
		s.header = append(s.header, ether[:12]...)
		s.header = append(s.header, tag...)
		s.header = append(s.header, ether[12:]...)
	} else {
		s.protocol = protoIPv4
		if ethertype == unix.ETH_P_IPV6 {
			s.protocol = protoIPv6
		}
	}
	size := len(payload)
	if !whole {
		size = max(size, min(max(length(ethertype, payload), s.least-before), s.most-before))
	}
	s.length = len(s.header) + size + s.stripped
	s.header = append(s.header, payload...)
	s.header = s.header[:min(len(s.header), headerSize)]
}

// length is what the packet says about its own, as only its start is here.
func length(ethertype uint16, b []byte) int {
	if (ethertype == unix.ETH_P_8021Q || ethertype == unix.ETH_P_8021AD) && len(b) >= tagSize {
		n := length(binary.BigEndian.Uint16(b[2:]), b[tagSize:])
		if n == 0 {
			return 0
		}
		return n + tagSize
	}
	switch {
	case ethertype == unix.ETH_P_IP && len(b) >= 4:
		return int(binary.BigEndian.Uint16(b[2:]))
	case ethertype == unix.ETH_P_IPV6 && len(b) >= 6:
		return int(binary.BigEndian.Uint16(b[4:])) + 40
	}
	return 0
}
