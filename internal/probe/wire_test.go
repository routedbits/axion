package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/testutil"
)

// request is an echo request as it was on the wire.
type request struct {
	ttl       int
	flowLabel uint32 // IPv6
	checksum  uint16
	df        bool // IPv4
}

// wire is a cable whose other end is played by the test: routers, and the
// destination behind them.
type wire struct {
	fd    int
	index int
	hops  int // distance of the destination

	mu       sync.Mutex
	requests []request
	mtu      int // behind the first router, 0 for no limit
	says     int // what it reports, 0 for nothing
}

// limit sets what gets through, and what a router reports about the rest.
func (w *wire) limit(mtu, says int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.mtu, w.says = mtu, says
}

func (w *wire) clear() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.requests = nil
}

// alike checks that nothing differs by which routers choose a link.
func (w *wire) alike(t *testing.T, what string) {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, r := range w.requests {
		if first := w.requests[0]; r.checksum != first.checksum || r.flowLabel != first.flowLabel {
			t.Errorf("%s: probes differ: %+v", what, w.requests)
			return
		}
	}
}

// router is the first one on the way to a destination.
func router(target netip.Addr) netip.Addr {
	if target.Is4() {
		return netip.MustParseAddr("10.77.0.9")
	}
	return netip.MustParseAddr("2001:db8:77::9")
}

var (
	wire4 = netip.MustParseAddr("10.77.0.2")
	wire6 = netip.MustParseAddr("2001:db8:77::2")
)

func newWire(t *testing.T, hops int) *wire {
	t.Helper()
	testutil.RequireNamespace(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	at := netlink.NewLinkAttrs()
	at.Name = "probe0"
	check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: at, PeerName: "probe1"}))
	near, err := netlink.LinkByName("probe0")
	check(err)
	t.Cleanup(func() { _ = netlink.LinkDel(near) })
	far, err := netlink.LinkByName("probe1")
	check(err)
	check(netlink.LinkSetUp(near))
	check(netlink.LinkSetUp(far))
	for _, a := range []string{"10.77.0.1/24", "2001:db8:77::1/64"} {
		n, err := netlink.ParseAddr(a)
		check(err)
		n.Flags = unix.IFA_F_NODAD
		check(netlink.AddrAdd(near, n))
	}
	for _, a := range []netip.Addr{wire4, wire6} {
		check(netlink.NeighSet(&netlink.Neigh{LinkIndex: near.Attrs().Index, IP: a.AsSlice(), HardwareAddr: far.Attrs().HardwareAddr, State: netlink.NUD_PERMANENT}))
	}
	const all = unix.ETH_P_ALL<<8&0xff00 | unix.ETH_P_ALL>>8 // in network order
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, all)
	check(err)
	w := &wire{fd: fd, index: far.Attrs().Index, hops: hops}
	check(unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: all, Ifindex: w.index}))
	check(unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 20000}))
	stop, stopped := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(stop); <-stopped; _ = unix.Close(fd) })
	go func() {
		defer close(stopped)
		b := make([]byte, 20000)
		for {
			select {
			case <-stop:
				return
			default:
			}
			n, from, err := unix.Recvfrom(fd, b, 0)
			if err != nil && !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
				t.Errorf("read: %v", err)
				return
			}
			if l, ok := from.(*unix.SockaddrLinklayer); err == nil && ok && l.Pkttype != unix.PACKET_OUTGOING {
				w.receive(t, b[:n])
			}
		}
	}()
	return w
}

// receive answers an echo request.
func (w *wire) receive(t *testing.T, frame []byte) {
	if len(frame) < 14+28 {
		return
	}
	ip := frame[14:]
	is4 := binary.BigEndian.Uint16(frame[12:]) == unix.ETH_P_IP
	r, header := request{}, 20
	switch {
	case is4 && ip[9] == protocolICMP && ip[20] == 8:
		r.ttl, r.checksum, r.df = int(ip[8]), binary.BigEndian.Uint16(ip[22:]), ip[6]&0x40 != 0
		ip = ip[:binary.BigEndian.Uint16(ip[2:])]
	case !is4 && ip[6] == protocolV6 && len(ip) >= 48 && ip[40] == 128:
		header = 40
		r.ttl, r.flowLabel, r.checksum = int(ip[7]), binary.BigEndian.Uint32(ip)&0xfffff, binary.BigEndian.Uint16(ip[42:])
	default:
		return
	}
	w.mu.Lock()
	w.requests = append(w.requests, r)
	mtu, says := w.mtu, w.says
	w.mu.Unlock()
	if mtu > 0 && len(ip) > mtu {
		if says == 0 {
			return
		}
		tooBig := icmp.Message{Type: ipv6.ICMPTypePacketTooBig, Body: &icmp.PacketTooBig{MTU: says, Data: ip[:128]}}
		if is4 { // the MTU is where others have nothing
			tooBig = icmp.Message{Type: ipv4.ICMPTypeDestinationUnreachable, Code: 4, Body: &icmp.RawBody{Data: append([]byte{0, 0, byte(says >> 8), byte(says)}, ip[:128]...)}}
		}
		w.answer(t, frame, is4, true, tooBig)
		return
	}
	if r.ttl < w.hops {
		exceeded := icmp.Message{Type: ipv4.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: ip[:min(len(ip), 128)]}}
		if !is4 {
			exceeded.Type = ipv6.ICMPTypeTimeExceeded
		}
		w.answer(t, frame, is4, true, exceeded)
		return
	}
	echo := ip[header:]
	reply := icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.Echo{
		ID: int(binary.BigEndian.Uint16(echo[4:])), Seq: int(binary.BigEndian.Uint16(echo[6:])), Data: echo[8:],
	}}
	if !is4 {
		reply.Type = ipv6.ICMPTypeEchoReply
	}
	w.answer(t, frame, is4, false, reply)
}

// answer sends a message back to where a frame came from, from its destination or
// a router.
func (w *wire) answer(t *testing.T, to []byte, is4, fromRouter bool, m icmp.Message) {
	if fromRouter {
		to = slices.Clone(to)
		if is4 {
			copy(to[14+16:], router(wire4).AsSlice())
		} else {
			copy(to[14+24:], router(wire6).AsSlice())
		}
	}
	out := append(append(append([]byte{}, to[6:12]...), to[:6]...), to[12:14]...)
	if is4 {
		b, err := m.Marshal(nil)
		if err != nil {
			t.Error(err)
			return
		}
		ip := append([]byte{0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, protocolICMP, 0, 0}, to[14+16:14+20]...)
		ip = append(ip, to[14+12:14+16]...)
		binary.BigEndian.PutUint16(ip[2:], uint16(20+len(b)))
		binary.BigEndian.PutUint16(ip[10:], testutil.Checksum(ip))
		out = append(append(out, ip...), b...)
	} else {
		source, destination := net.IP(to[14+8:14+24]), net.IP(to[14+24:14+40])
		b, err := m.Marshal(icmp.IPv6PseudoHeader(destination, source))
		if err != nil {
			t.Error(err)
			return
		}
		ip := binary.BigEndian.AppendUint16([]byte{0x60, 0, 0, 0}, uint16(len(b)))
		ip = append(append(append(ip, protocolV6, 64), destination...), source...)
		out = append(append(out, ip...), b...)
	}
	if err := unix.Sendto(w.fd, out, 0, &unix.SockaddrLinklayer{Ifindex: w.index}); err != nil {
		t.Errorf("answer: %v", err)
	}
}

// TestProbesLookAlike: routers that share traffic between several links choose
// by what does not differ here, so that one trace sees one path.
func TestProbesLookAlike(t *testing.T) {
	w := newWire(t, 3)
	for _, target := range []netip.Addr{wire4, wire6} {
		for _, o := range []Options{{Hops: 5, Size: 56}, {Hops: 5, Size: 3}, {Hops: 5}, {Size: 56}, {Size: 56, DF: true}} {
			w.clear()
			o.Target, o.Count, o.Interval, o.Timeout = target, 3, MinInterval, 500*time.Millisecond
			answers := map[string]int{}
			if err := Run(context.Background(), o, func(r Result) error { answers[r.Kind]++; return nil }); err != nil {
				t.Fatal(err)
			}
			if answers[Reply] < 3 || o.Hops > 0 && answers[Exceeded] != 6 {
				t.Errorf("%+v: answers %v", o, answers)
			}
			w.alike(t, fmt.Sprintf("%+v", o))
		}
	}
}
