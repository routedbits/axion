package sflow

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	mdl "github.com/mdlayher/netlink"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/test/fuzz"
)

// heard is a sample as a collector reads it.
type heard struct {
	flow                                  bool
	index, rate, pool, drops, in, out     uint32
	protocol, length, stripped            uint32
	header                                []byte
	bytesIn, bytesOut, packetsIn, packets uint64
}

// decode follows the specification, and fails if something is left.
func decode(b []byte) (agent netip.Addr, seq uint32, out []heard, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("too short: %v", r)
		}
	}()
	next := func() uint32 { v := binary.BigEndian.Uint32(b); b = b[4:]; return v }
	long := func() uint64 { return uint64(next())<<32 | uint64(next()) }
	if v := next(); v != 5 {
		return agent, 0, nil, fmt.Errorf("version %d", v)
	}
	size := 4
	if next() == 2 {
		size = 16
	}
	agent, _ = netip.AddrFromSlice(b[:size])
	b = b[size:]
	next()
	seq = next()
	next()
	for range next() {
		kind, size := next(), int(next())
		rest := len(b) - size
		h := heard{flow: kind == 1}
		next()
		h.index = next()
		if h.flow {
			h.rate, h.pool, h.drops, h.in, h.out = next(), next(), next(), next(), next()
		}
		if n := next(); n != 1 {
			return agent, seq, nil, fmt.Errorf("%d records", n)
		}
		next()
		if l := int(next()); len(b)-l != rest {
			return agent, seq, nil, errors.New("lengths do not match")
		}
		if h.flow {
			h.protocol, h.length, h.stripped = next(), next(), next()
			n := int(next())
			h.header, b = b[:n], b[(n+3)&^3:]
		} else {
			next()
			next()
			long()
			next()
			next()
			h.bytesIn, h.packetsIn = long(), uint64(next())
			for range 5 {
				next()
			}
			h.bytesOut, h.packets = long(), uint64(next())
			for range 5 {
				next()
			}
		}
		if len(b) != rest {
			return agent, seq, nil, fmt.Errorf("%d bytes are left", len(b)-rest)
		}
		out = append(out, h)
	}
	if len(b) > 0 {
		return agent, seq, nil, errors.New("more than it says")
	}
	return agent, seq, out, nil
}

// TestTraffic samples real packets in both directions, with and without VLAN, IPv4 and IPv6.
func TestTraffic(t *testing.T) {
	testutil.RequireNamespace(t)
	if _, err := os.Stat("/sys/module/nfnetlink_log"); err != nil {
		t.Skip("the kernel has not loaded nfnetlink_log")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth56"}, PeerName: "eth57"}))
	link := func(name string) netlink.Link {
		t.Helper()
		l, err := netlink.LinkByName(name)
		check(err)
		return l
	}
	card, other := link("eth56"), link("eth57")
	t.Cleanup(func() { _ = netlink.LinkDel(card) })
	check(netlink.LinkSetUp(card))
	check(netlink.LinkSetUp(other))
	check(netlink.LinkAdd(&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Name: "eth56.5", ParentIndex: card.Attrs().Index}, VlanId: 5}))
	check(netlink.LinkSetUp(link("eth56.5")))
	for name, a := range map[string][2]string{"eth56": {"10.9.56.1/24", "10.9.56.2"}, "eth56.5": {"2001:db8:56::1/64", "2001:db8:56::2"}} {
		p := netip.MustParsePrefix(a[0])
		check(netlink.AddrAdd(link(name), &netlink.Addr{IPNet: &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}, Flags: unix.IFA_F_NODAD}))
		check(netlink.NeighAdd(&netlink.Neigh{LinkIndex: link(name).Attrs().Index, State: netlink.NUD_PERMANENT, IP: net.ParseIP(a[1]), HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 2}}))
	}

	// Two collectors, and one that nobody can reach, even if a test beside has a default route.
	nowhere := netlink.Route{Dst: &net.IPNet{IP: net.IPv4(203, 0, 113, 1).To4(), Mask: net.CIDRMask(32, 32)}, Type: unix.RTN_UNREACHABLE}
	check(netlink.RouteAdd(&nowhere))
	t.Cleanup(func() { _ = netlink.RouteDel(&nowhere) })
	var mu sync.Mutex
	var samples []heard
	datagrams := 0
	collector, err := net.ListenPacket("udp", "127.0.0.1:0")
	check(err)
	t.Cleanup(func() { _ = collector.Close() })
	go func() { // a test
		b := make([]byte, 65536)
		for {
			n, _, err := collector.ReadFrom(b)
			if err != nil {
				return
			}
			agent, _, l, err := decode(bytes.Clone(b[:n]))
			if err != nil || agent.String() != "192.0.2.56" || n > maxDatagram {
				t.Errorf("datagram from %s with %d bytes: %v", agent, n, err)
			}
			mu.Lock()
			samples = append(samples, l...)
			datagrams++
			mu.Unlock()
		}
	}()
	a := New(slog.New(slog.DiscardHandler), func() ([]Counters, error) {
		return []Counters{{Name: "eth56", Index: uint32(card.Attrs().Index), Ethernet: true, InBytes: 1 << 40, OutPackets: 77}, {Name: "eth1", Index: 99}}, nil
	})
	table := nft.Table{Run: nft.Exec, Name: "netdev axion_sflow_test"}
	check(table.Load(t.Context(), "\tchain o { type filter hook egress device \"eth56\" priority -500; policy accept;\n"+Rules("eth56", 10)+"\t}\n"+
		"\tchain i { type filter hook ingress device \"eth57\" priority -500; policy accept;\n"+Rules("eth57", 1)+"\t}\n"))
	t.Cleanup(func() { _, _ = nft.Exec(context.Background(), "", "delete", "table", "netdev", "axion_sflow_test") })
	local := netip.MustParseAddrPort(collector.LocalAddr().String())
	a.Configure(Options{Agent: netip.MustParseAddr("192.0.2.56"), Interfaces: map[string]int{"eth56": 10, "eth57": 1}, Interval: time.Minute,
		Collectors: []Collector{{Name: "a", Address: local}, {Name: "b", Address: netip.MustParseAddrPort("203.0.113.1:6343")}}})
	ctx, stop := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { a.Run(ctx); close(ended) }() // a test
	t.Cleanup(func() { stop(); <-ended })
	wait := func(what string, f func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !f(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: %+v", what, a.Status())
			}
		}
	}
	wait("nothing is sent", func() bool { s := a.Status(); return s.Collectors[0].Datagrams > 0 })

	const packets, size = 1000, 900
	for _, to := range []string{"10.9.56.2", "2001:db8:56::2"} {
		c, err := net.Dial("udp", net.JoinHostPort(to, "9"))
		check(err)
		for i := range packets {
			_, err := c.Write(make([]byte, size))
			check(err)
			if i%100 == 0 {
				time.Sleep(10 * time.Millisecond)
			}
		}
		check(c.Close())
	}
	wait("samples are missing", func() bool { s := a.Status(); return s.Interfaces[1].Samples >= 2*packets })
	time.Sleep(1200 * time.Millisecond) // what waits is sent
	mu.Lock()
	defer mu.Unlock()
	estimated, tagged := map[bool]int{}, 0
	seen := map[uint32]int{}
	for _, s := range samples {
		if !s.flow {
			if s.index != uint32(card.Attrs().Index) || s.bytesIn != 1<<40 || s.packets != 77 {
				t.Errorf("counters: %+v", s)
			}
			seen[0]++
			continue
		}
		out := s.index == uint32(card.Attrs().Index)
		if out && (s.out != s.index || s.in != 0 || s.rate != 10) || !out && (s.in != s.index || s.out != 0 || s.rate != 1) {
			t.Errorf("interfaces or rate: %+v", s)
		}
		if s.protocol != protoEthernet || !bytes.Equal(s.header[6:12], card.Attrs().HardwareAddr) {
			t.Fatalf("not the start of a frame: %+v", s)
		}
		headers := 14 + 20 + 8 + 4
		switch ethertype := binary.BigEndian.Uint16(s.header[12:]); ethertype {
		case unix.ETH_P_8021Q:
			if binary.BigEndian.Uint16(s.header[14:]) != 5 || binary.BigEndian.Uint16(s.header[16:]) != unix.ETH_P_IPV6 {
				t.Errorf("tag: %x", s.header[:20])
			}
			headers += 4 + 20
			if s.header[18+6] != unix.IPPROTO_UDP {
				continue
			}
			tagged++
		case unix.ETH_P_IP:
		default: // the kernel looks for routers
			continue
		}
		if int(s.length) != headers+size || len(s.header) != headerSize {
			t.Errorf("%d bytes, and %d of the header, not %d", s.length, len(s.header), headers+size)
		}
		estimated[out] += int(s.rate)
	}
	if estimated[false] != 2*packets || tagged < packets {
		t.Errorf("one of one packet: %d, with tag %d", estimated[false], tagged)
	}
	// Six times the standard deviation, or about once in a billion runs.
	if n := estimated[true]; n < 2*packets-800 || n > 2*packets+800 {
		t.Errorf("one of ten packets: estimated %d of %d", n, 2*packets)
	}
	mu.Unlock()
	wait("datagrams are missing", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return int(a.Status().Collectors[0].Datagrams) == datagrams
	})
	mu.Lock()
	s := a.Status()
	if s.Lost != 0 || s.Agent != "192.0.2.56" || seen[0] != 1 || s.Collectors[1].Datagrams != 0 || s.Interfaces[0].Index != card.Attrs().Index {
		t.Errorf("status %+v, %d datagrams, %d counters", s, datagrams, seen[0])
	}

	a.Configure(Options{})
	wait("it goes on", func() bool {
		c, err := listen() // only one can
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	})
	if s := a.Status(); len(s.Collectors)+len(s.Interfaces) > 0 {
		t.Errorf("after it was removed: %+v", s)
	}
}

// TestLost: numbers that are missing are counted, and told to collectors.
func TestLost(t *testing.T) {
	s := session{options: Options{Interfaces: map[string]int{"eth0": 10}}, samples: map[string]uint64{}, writer: writer{agent: netip.MustParseAddr("2001:db8::1"), sources: map[uint32]*source{}}}
	long := append([]byte{0x45, 0, 5, 220}, make([]byte, headerSize-4)...)
	early := message(t, "eth9 10 0 255", 0, 0x0800, []byte{0x45})
	early.Data = early.Data[:len(early.Data)-8-8] // the number and the packet
	s.take(early, time.Now())
	for _, seq := range []uint32{0xfffffffe, 0xffffffff, 4} {
		s.take(message(t, "eth0 10 1024 2047", seq, 0x0800, long), time.Now())
	}
	s.take(message(t, "eth9 10 0 255", 5, 0x0800, []byte{0x45}), time.Now()) // of a rule that is gone
	s.take(message(t, "eth9 10 0 255", 0, 0x0800, []byte{0x45}), time.Now()) // from the beginning
	agent, _, l, err := decode(s.writer.take(time.Now()))
	if err != nil || agent.String() != "2001:db8::1" || len(l) != 3 || l[2].drops != 4 || s.lost != 4 || l[2].pool != 70 {
		t.Fatalf("%+v %v", l, err)
	}
	if l[0].protocol != protoIPv4 || l[0].length != 1500 || l[0].stripped != 0 {
		t.Errorf("a tunnel: %+v", l[0])
	}
}

// TestLength: a stranger does not decide how much a packet counts for.
func TestLength(t *testing.T) {
	ether := []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0}
	claim := func(size, total int) []byte {
		return append([]byte{0x45, 0, byte(total >> 8), byte(total)}, make([]byte, size-4)...)
	}
	for _, x := range []struct{ seen, says, least, most, want int }{
		{46, 65535, 0, 255, 46}, {128, 65535, 0, 255, 255}, {128, 20, 1024, 2047, 1024}, {128, 1500, 1024, 2047, 1500}, {128, 0, 65536, 1 << 20, 65536},
	} {
		for _, out := range []bool{false, true} {
			s, payload := sample{out: out, least: x.least, most: x.most}, claim(x.seen, x.says)
			if out { // the limits are for all of it, and so is the part that is seen
				s.least, s.most = s.least+len(ether), s.most+len(ether)
				payload = append(slices.Clone(ether), payload...)
				if x.seen == headerSize {
					payload = payload[:headerSize]
				}
			}
			if s.complete(0x0800, ether, nil, payload); s.length != len(ether)+x.want+checksum {
				t.Errorf("%+v leaving %v: %d", x, out, s.length)
			}
		}
	}
}

// TestSlowCollector: others do not wait, or go without, because of one.
func TestSlowCollector(t *testing.T) {
	stuck, end := net.Pipe()
	defer func() { _ = end.Close() }()
	good, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = good.Close() }()
	c, err := net.Dial("udp", good.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	s := session{conns: []net.Conn{stuck, c}, status: make([]CollectorStatus, 2), writer: writer{agent: netip.MustParseAddr("192.0.2.1"), sources: map[uint32]*source{}}}
	s.writer.flow(&sample{index: 1, rate: 1, header: []byte{1}}, 0)
	s.send(time.Now().Add(-time.Second)) // it was busy
	if s.status[0].Failed != 1 || s.status[1].Datagrams != 1 {
		t.Errorf("%+v", s.status)
	}
}

func message(t testing.TB, prefix string, seq uint32, ethertype uint16, payload []byte) mdl.Message {
	b, err := mdl.MarshalAttributes([]mdl.Attribute{
		{Type: attrPacket, Data: append(binary.BigEndian.AppendUint16(nil, ethertype), 0, 0)},
		{Type: attrIn, Data: []byte{0, 0, 0, 7}}, {Type: attrPrefix, Data: append([]byte(prefix), 0)},
		{Type: attrSequence, Data: binary.BigEndian.AppendUint32(nil, seq)}, {Type: attrPayload, Data: payload},
	})
	if err != nil {
		t.Fatal(err)
	}
	return mdl.Message{Header: mdl.Header{Type: logPacket}, Data: append([]byte{0, 0, 0, 56}, b...)}
}

// FuzzPacket: what strangers send is never read beyond its end, and gives valid datagrams.
func FuzzPacket(f *testing.F) {
	f.Add(uint16(0x0800), []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0}, []byte{0, 5, 0x81, 0}, []byte{0x45, 0, 5, 220}, false)
	f.Add(uint16(0x8100), []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x81, 0}, []byte(nil), []byte{0, 5, 0x81, 0, 0, 6, 0x86, 0xdd, 0x60}, true)
	f.Add(uint16(0x86dd), []byte(nil), []byte(nil), []byte(strings.Repeat("x", 128)), true)
	f.Fuzz(func(t *testing.T, ethertype uint16, ether, tag, payload []byte, out bool) {
		fuzz.Limit(t)
		if len(tag) != 0 && len(tag) != tagSize || len(ether) > 64 {
			return
		}
		s := sample{rate: 1, index: 1, out: out, least: 256, most: 511}
		s.complete(ethertype, ether, tag, payload)
		w := writer{agent: netip.MustParseAddr("192.0.2.1"), sources: map[uint32]*source{}}
		w.flow(&s, 0)
		_, _, l, err := decode(w.take(time.Now()))
		if err != nil || len(l) != 1 || len(l[0].header) > headerSize || int(l[0].length) < len(l[0].header) || len(payload) <= 511 && l[0].length > 511+64+tagSize+checksum {
			t.Errorf("%+v %v", l, err)
		}
	})
}
