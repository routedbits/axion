package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/supervise"
)

const (
	defaultTTL   = 64
	protocolICMP = 1
	protocolV6   = 58
)

// socket is a raw ICMP socket.
type socket struct {
	o    Options
	id   uint16
	conn net.PacketConn
	v4   *ipv4.PacketConn
	v6   *ipv6.PacketConn
	out  chan answer
	done chan struct{}
}

func open(o Options) (transport, error) {
	network, local := "ip4:icmp", "0.0.0.0"
	if o.Target.Is6() {
		network, local = "ip6:ipv6-icmp", "::"
	}
	if o.Source.IsValid() {
		local = o.Source.String()
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		return errors.Join(c.Control(func(fd uintptr) { err = pathMTU(int(fd), o) }), err, outbound.Bind(c, o.Device))
	}}
	conn, err := lc.ListenPacket(context.Background(), network, local)
	if err != nil {
		return nil, err
	}
	s := &socket{o: o, id: uint16(rand.Uint32()), conn: conn, out: make(chan answer, 64), done: make(chan struct{})} //nolint:gosec // only tells probes apart
	if o.Target.Is4() {
		s.v4 = ipv4.NewPacketConn(conn)
		err = s.v4.SetControlMessage(ipv4.FlagTTL, true)
	} else {
		s.v6 = ipv6.NewPacketConn(conn)
		err = s.v6.SetControlMessage(ipv6.FlagHopLimit, true)
	}
	if err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	supervise.Go("probe", s.receive)
	return s, nil
}

// pathMTU makes probes independent of what the kernel knows about the path. For
// IPv4, a search does not teach it either, unless another raw socket for ICMP is
// open, such as that of a ping. For IPv6, the kernel learns from all reports.
func pathMTU(fd int, o Options) error {
	switch {
	case o.Target.Is4() && o.search:
		// This mode cannot prohibit fragments, so send writes the header.
		return errors.Join(unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_INTERFACE),
			unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_HDRINCL, 1))
	case o.Target.Is6() && o.DF:
		return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE)
	case o.Target.Is6():
		return nil
	case o.DF:
		return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DONT)
}

func (s *socket) answers() <-chan answer { return s.out }

func (s *socket) close() {
	close(s.done)
	_ = s.conn.Close()
}

func (s *socket) send(seq uint16, ttl, size int) error {
	if ttl == 0 {
		ttl = defaultTTL
	}
	var kind icmp.Type = ipv4.ICMPTypeEcho
	err := error(nil)
	if s.v4 != nil {
		err = s.v4.SetTTL(ttl)
	} else {
		kind = ipv6.ICMPTypeEchoRequest
		err = s.v6.SetHopLimit(ttl)
	}
	if err != nil {
		return err
	}
	m := icmp.Message{Type: kind, Body: &icmp.Echo{ID: int(s.id), Seq: int(seq), Data: payload(seq, size, s.v6 != nil)}}
	b, err := m.Marshal(nil) // the kernel adds the checksum for IPv6
	if err != nil {
		return err
	}
	if s.v4 != nil && s.o.search {
		b = append(s.header(ttl), b...)
	}
	_, err = s.conn.WriteTo(b, &net.IPAddr{IP: s.o.Target.AsSlice()})
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno // the rest only repeats the addresses
	}
	return err
}

// payload returns the data of a probe. Its first two bytes make up for the sequence
// number, so that all probes of a run have the same checksum: some routers that
// share traffic between several links choose by it, and a trace would mix paths.
// For IPv6 the checksum includes the size, which a search for the path MTU changes.
func payload(seq uint16, size int, is6 bool) []byte {
	b := make([]byte, size)
	if size >= 2 {
		sum := uint32(seq)
		if is6 {
			sum += uint32(size)
		}
		binary.BigEndian.PutUint16(b, ^uint16(sum+sum>>16)) // folded, as the checksum is
	}
	return b
}

// header returns an IPv4 header that prohibits fragments. The kernel adds the
// length, the checksum, and the source if it is missing.
func (s *socket) header(ttl int) []byte {
	h := make([]byte, 20)
	h[0], h[6], h[8], h[9] = 4<<4|5, 0x40, byte(ttl), protocolICMP
	if s.o.Source.IsValid() {
		copy(h[12:], s.o.Source.AsSlice())
	}
	copy(h[16:], s.o.Target.AsSlice())
	return h
}

func (s *socket) receive() {
	defer close(s.out)
	buf := make([]byte, 10000)
	for {
		var n, ttl int
		var from net.Addr
		var err error
		if s.v4 != nil {
			var c *ipv4.ControlMessage
			if n, c, from, err = s.v4.ReadFrom(buf); c != nil {
				ttl = c.TTL
			}
		} else {
			var c *ipv6.ControlMessage
			if n, c, from, err = s.v6.ReadFrom(buf); c != nil {
				ttl = c.HopLimit
			}
		}
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue // errors of single packets are reported here as well
		}
		a, ok := parse(buf[:n], s.v4 != nil, s.id)
		if !ok {
			continue
		}
		a.at, a.TTL = time.Now(), ttl
		if ip, isIP := from.(*net.IPAddr); isIP {
			f, _ := netip.AddrFromSlice(ip.IP)
			a.From = f.Unmap()
		}
		select {
		case s.out <- a:
		case <-s.done:
			return
		}
	}
}

const packetTooBig = "packet too big"

var unreachable4 = map[int]string{
	0: "network unreachable", 1: "host unreachable", 2: "protocol unreachable", 3: "port unreachable",
	4: packetTooBig, 9: "network prohibited", 10: "host prohibited", 13: "filtered",
}

var unreachable6 = map[int]string{
	0: "no route", 1: "filtered", 2: "beyond scope", 3: "address unreachable", 4: "port unreachable",
	5: "source address refused", 6: "route rejected",
}

func reason(names map[int]string, code int) string {
	if s := names[code]; s != "" {
		return s
	}
	return fmt.Sprintf("unreachable, code %d", code)
}

func icmpProtocol(is4 bool) int {
	if is4 {
		return protocolICMP
	}
	return protocolV6
}

// parse recognizes answers to probes with an ID.
func parse(b []byte, is4 bool, id uint16) (a answer, ok bool) {
	m, err := icmp.ParseMessage(icmpProtocol(is4), b)
	if err != nil {
		return a, false
	}
	if body, isEcho := m.Body.(*icmp.Echo); isEcho {
		if m.Type != ipv4.ICMPTypeEchoReply && m.Type != ipv6.ICMPTypeEchoReply || body.ID != int(id) {
			return a, false
		}
		a.seq, a.Kind, a.Bytes = uint16(body.Seq), Reply, len(b)
		return a, true
	}
	var original []byte
	if a.Result, original, ok = problem(m, b, is4); !ok {
		return a, false
	}
	var gotID uint16
	gotID, a.seq, ok = quoted(original, is4)
	return a, ok && gotID == id
}

// problem reads a message b about a packet that did not arrive, and returns what it
// quotes of that packet.
func problem(m *icmp.Message, b []byte, is4 bool) (r Result, original []byte, ok bool) {
	switch body := m.Body.(type) {
	case *icmp.TimeExceeded:
		r.Kind, original, r.MPLS = Exceeded, body.Data, labels(body.Extensions)
	case *icmp.DstUnreach:
		r.Kind, original, r.MPLS = Unreachable, body.Data, labels(body.Extensions)
		if is4 {
			r.Detail = reason(unreachable4, m.Code)
			if m.Code == 4 && len(b) >= 8 {
				r.MTU = int(binary.BigEndian.Uint16(b[6:]))
			}
		} else {
			r.Detail = reason(unreachable6, m.Code)
		}
	case *icmp.PacketTooBig:
		r.Kind, r.Detail, r.MTU, original = Unreachable, packetTooBig, body.MTU, body.Data
	default:
		return r, nil, false
	}
	return r, original, true
}

// quoted finds the ID and sequence number of the echo request that an error
// message quotes.
func quoted(b []byte, is4 bool) (id, seq uint16, ok bool) {
	request := byte(128)
	if is4 {
		request = 8
	}
	e := transportHeader(b, is4, icmpProtocol(is4))
	if e == nil {
		return 0, 0, false
	}
	return binary.BigEndian.Uint16(e[4:]), binary.BigEndian.Uint16(e[6:]), e[0] == request
}

// transportHeader returns what follows the IP header of a quoted packet, at least 8
// bytes, or nil if it is something else.
func transportHeader(b []byte, is4 bool, protocol int) []byte {
	header, next := 40, 6
	if is4 {
		if len(b) < 20 {
			return nil
		}
		header, next = int(b[0]&15)*4, 9
	}
	if header < 20 || len(b) < header+8 || int(b[next]) != protocol {
		return nil
	}
	return b[header:]
}

func labels(ext []icmp.Extension) (out []int) {
	for _, e := range ext {
		if s, ok := e.(*icmp.MPLSLabelStack); ok {
			for _, l := range s.Labels {
				out = append(out, l.Label)
			}
		}
	}
	return out
}
