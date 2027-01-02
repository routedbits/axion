package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/supervise"
)

const (
	protocolTCP = 6

	tcpSYN, tcpRST, tcpACK = 0x02, 0x04, 0x10
)

// flowSocket sends the probes of several flows, whose addresses and ports do not
// change. Only the sequence number tells the probes of a flow apart: it is not part of any
// hash, and among the 8 bytes that every router quotes.
//
// It sends nothing but SYN. The kernel knows no connection to which the answer could
// belong, so it resets it at once. The destination keeps nothing, and its service does not
// notice.
type flowSocket struct {
	target, source netip.Addr
	port           int
	icmp           net.PacketConn
	raw            net.PacketConn // for TCP
	reserved       []io.Closer    // ports that nobody else may use meanwhile
	ports          []int          // by flow
	base           []uint32       // first sequence number, by flow
	label          []uint32       // IPv6 flow label, by flow
	out            chan flowAnswer
	done           chan struct{}
}

func openFlows(o Options) (_ flowTransport, err error) {
	s := &flowSocket{target: o.Target, port: o.Port, out: make(chan flowAnswer, 64), done: make(chan struct{})}
	defer func() {
		if err != nil {
			s.close()
		}
	}()
	if s.source, err = sourceFor(o, s.port); err != nil {
		return nil, err
	}
	for range o.Paths {
		if err = s.addFlow(o.Device); err != nil {
			return nil, err
		}
	}
	if s.icmp, err = s.listen(o.Device, "icmp", "ipv6-icmp", nil); err != nil {
		return nil, err
	}
	if s.raw, err = s.listen(o.Device, "tcp", "tcp", s.ownHeader); err != nil {
		return nil, err
	}
	if err = s.filter(); err != nil {
		return nil, err
	}
	supervise.Go("probe", func() { s.receive(s.raw, s.segment) })
	supervise.Go("probe", func() { s.receive(s.icmp, s.report) })
	return s, nil
}

// sourceFor asks the kernel which address it uses for a destination. That sends nothing.
func sourceFor(o Options, port int) (netip.Addr, error) {
	if o.Source.IsValid() {
		return o.Source, nil
	}
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error { return outbound.Bind(c, o.Device) }}
	c, err := d.Dial("udp", net.JoinHostPort(o.Target.String(), strconv.Itoa(port)))
	if err != nil {
		return netip.Addr{}, err
	}
	defer func() { _ = c.Close() }()
	a, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, errors.New("the address to send from is not known")
	}
	return a.AddrPort().Addr().Unmap(), nil
}

// addFlow takes a free port.
func (s *flowSocket) addFlow(device string) error {
	s.base, s.label = append(s.base, rand.Uint32()), append(s.label, 1+rand.Uint32N(0xfffff)) //nolint:gosec // only tells probes and flows apart
	c, port, err := reserve(s.source, device)
	if err != nil {
		return err
	}
	s.reserved, s.ports = append(s.reserved, c), append(s.ports, port)
	return nil
}

// reserve takes a TCP port without listening on it.
func reserve(source netip.Addr, device string) (io.Closer, int, error) {
	family, address := unix.AF_INET6, unix.Sockaddr(&unix.SockaddrInet6{Addr: source.As16()})
	if source.Is4() {
		family, address = unix.AF_INET, &unix.SockaddrInet4{Addr: source.As4()}
	}
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, 0, err
	}
	f := os.NewFile(uintptr(fd), "port")
	if device != "" {
		err = unix.BindToDevice(fd, device)
	}
	if err = errors.Join(err, unix.Bind(fd, address)); err == nil {
		address, err = unix.Getsockname(fd)
	}
	if err != nil {
		return nil, 0, errors.Join(err, f.Close())
	}
	switch a := address.(type) {
	case *unix.SockaddrInet4:
		return f, a.Port, nil
	case *unix.SockaddrInet6:
		return f, a.Port, nil
	}
	return nil, 0, errors.Join(errors.New("the port to send from is not known"), f.Close())
}

// listen opens a raw socket for a protocol.
func (s *flowSocket) listen(device, v4, v6 string, control func(fd int) error) (net.PacketConn, error) {
	network := "ip4:" + v4
	if s.target.Is6() {
		network = "ip6:" + v6
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		if err := outbound.Bind(c, device); err != nil || control == nil {
			return err
		}
		var err error
		return errors.Join(c.Control(func(fd uintptr) { err = control(int(fd)) }), err)
	}}
	return lc.ListenPacket(context.Background(), network, s.source.String())
}

// ownHeader lets send write the IP header, for the distance and the flow label.
func (s *flowSocket) ownHeader(fd int) error {
	if s.target.Is6() {
		return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_HDRINCL, 1)
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_HDRINCL, 1)
}

// filter keeps all other TCP traffic of the router away.
func (s *flowSocket) filter() error {
	load := func(offset uint32) []bpf.Instruction { // of the TCP header
		if s.target.Is6() {
			return []bpf.Instruction{bpf.LoadAbsolute{Off: offset, Size: 2}}
		}
		return []bpf.Instruction{bpf.LoadMemShift{Off: 0}, bpf.LoadIndirect{Off: offset, Size: 2}}
	}
	program := append(load(0), bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(s.port), SkipTrue: 1}, bpf.RetConstant{Val: 0})
	program = append(program, load(2)...)
	for i, p := range s.ports {
		program = append(program, bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(p), SkipTrue: uint8(len(s.ports) - i)})
	}
	program = append(program, bpf.RetConstant{Val: 0}, bpf.RetConstant{Val: 128})
	code, err := bpf.Assemble(program)
	if err != nil {
		return err
	}
	if s.target.Is6() {
		return ipv6.NewPacketConn(s.raw).SetBPF(code)
	}
	return ipv4.NewPacketConn(s.raw).SetBPF(code)
}

func (s *flowSocket) answers() <-chan flowAnswer { return s.out }

func (s *flowSocket) sourcePort(flow int) int { return s.ports[flow] }

func (s *flowSocket) close() {
	close(s.done)
	for _, c := range []net.PacketConn{s.icmp, s.raw} {
		if c != nil {
			_ = c.Close()
		}
	}
	for _, c := range s.reserved {
		_ = c.Close()
	}
}

func (s *flowSocket) send(flow int, n uint32, ttl int) error {
	if ttl == 0 {
		ttl = defaultTTL
	}
	_, err := s.raw.WriteTo(s.syn(flow, n, ttl), &net.IPAddr{IP: s.target.AsSlice()})
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno // the rest only repeats the addresses
	}
	return err
}

// syn returns an IP packet that asks for a connection.
func (s *flowSocket) syn(flow int, n uint32, ttl int) []byte {
	t := make([]byte, 24)
	binary.BigEndian.PutUint16(t, uint16(s.ports[flow]))
	binary.BigEndian.PutUint16(t[2:], uint16(s.port))
	binary.BigEndian.PutUint32(t[4:], s.base[flow]+n)
	t[12], t[13] = byte(len(t)/4)<<4, tcpSYN
	binary.BigEndian.PutUint16(t[14:], 0xffff)         // window
	copy(t[20:], []byte{2, 4, 1220 >> 8, 1220 & 0xff}) // the largest segment that fits everywhere
	sum := checksum(s.source.AsSlice(), s.target.AsSlice(), []byte{0, protocolTCP, 0, byte(len(t))}, t)
	binary.BigEndian.PutUint16(t[16:], sum)
	var h []byte
	if s.target.Is6() {
		h = binary.BigEndian.AppendUint32(nil, 6<<28|s.label[flow])
		h = append(h, 0, byte(len(t)), protocolTCP, byte(ttl))
	} else { // the kernel adds the length and the checksum
		h = []byte{4<<4 | 5, 0, 0, 0, 0, 0, 0x40, 0, byte(ttl), protocolTCP, 0, 0}
	}
	return slices.Concat(h, s.source.AsSlice(), s.target.AsSlice(), t)
}

// checksum is that of TCP. All parts have an even length.
func checksum(parts ...[]byte) uint16 {
	sum := uint32(0)
	for _, b := range parts {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
	}
	sum = sum>>16 + sum&0xffff
	return ^uint16(sum + sum>>16)
}

func (s *flowSocket) receive(c net.PacketConn, parse func([]byte) (flowAnswer, bool)) {
	buf := make([]byte, 2000)
	for {
		n, from, err := c.ReadFrom(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue // errors of single packets are reported here as well
		}
		a, ok := parse(buf[:n])
		if !ok {
			continue
		}
		a.at = time.Now()
		if ip, isIP := from.(*net.IPAddr); isIP {
			f, _ := netip.AddrFromSlice(ip.IP)
			a.From = f.Unmap()
		}
		if a.Kind == Reply && a.From != s.target {
			continue // TCP knows no answers from elsewhere
		}
		select {
		case s.out <- a:
		case <-s.done:
			return
		}
	}
}

// segment recognizes answers of the destination to a SYN.
func (s *flowSocket) segment(b []byte) (a flowAnswer, ok bool) {
	if len(b) < 20 || int(binary.BigEndian.Uint16(b)) != s.port || b[13]&tcpACK == 0 {
		return a, false
	}
	a.flow = slices.Index(s.ports, int(binary.BigEndian.Uint16(b[2:])))
	if a.flow < 0 {
		return a, false
	}
	a.Kind = Reply
	if a.n, ok = s.number(a.flow, binary.BigEndian.Uint32(b[8:])-1); !ok {
		return a, false
	}
	// If a reset got lost, the destination still waits for the connection before. It
	// answers the next SYN with a mere ACK, which repeats the old number.
	a.newest = b[13]&(tcpSYN|tcpRST) == 0
	if b[13]&tcpRST != 0 {
		a.Detail = "port closed"
	}
	return a, true
}

// number tells which probe of a flow has a sequence number.
func (s *flowSocket) number(flow int, seq uint32) (n uint32, ok bool) {
	n = seq - s.base[flow]
	return n, n < maxProbes
}

// report recognizes ICMP messages about probes.
func (s *flowSocket) report(b []byte) (a flowAnswer, ok bool) {
	is4 := s.target.Is4()
	m, err := icmp.ParseMessage(icmpProtocol(is4), b)
	if err != nil {
		return a, false
	}
	var original []byte
	if a.Result, original, ok = problem(m, b, is4); !ok {
		return a, false
	}
	t := transportHeader(original, is4, protocolTCP)
	if t == nil || int(binary.BigEndian.Uint16(t[2:])) != s.port {
		return a, false
	}
	if a.flow = slices.Index(s.ports, int(binary.BigEndian.Uint16(t))); a.flow < 0 {
		return a, false
	}
	a.n, ok = s.number(a.flow, binary.BigEndian.Uint32(t[4:]))
	return a, ok
}
