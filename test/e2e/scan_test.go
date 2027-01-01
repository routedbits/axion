//go:build e2e

package e2e

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/features/firewall"
)

// segment is the other end of the cable of a router: its frames come in UDP packets.
type segment struct {
	conn   *net.UDPConn
	router net.HardwareAddr
	own    net.HardwareAddr

	mu    sync.Mutex
	hosts map[netip.Addr]bool // whose ARP requests are answered
	got   map[netip.Addr]int  // IPv4 packets for them
	asked int                 // requests of the router
	said  int                 // replies of the router to requests from visitor
}

func plug(t *testing.T, local, remote string, router string) *segment {
	laddr, err := net.ResolveUDPAddr("udp", local)
	check(t, err)
	raddr, err := net.ResolveUDPAddr("udp", remote)
	check(t, err)
	conn, err := net.DialUDP("udp", laddr, raddr)
	check(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	mac, err := net.ParseMAC(router)
	check(t, err)
	s := &segment{conn: conn, router: mac, own: net.HardwareAddr{2, 0, 0, 0, 0, 9}, hosts: map[netip.Addr]bool{}, got: map[netip.Addr]int{}}
	go s.listen()
	return s
}

func (s *segment) listen() {
	buf := make([]byte, 65536)
	for {
		n, err := s.conn.Read(buf)
		if err != nil {
			if strings.Contains(err.Error(), "closed") {
				return
			}
			continue // the machine is not there yet
		}
		f := buf[:n]
		if n < 42 {
			continue
		}
		switch binary.BigEndian.Uint16(f[12:]) {
		case 0x0806:
			target := netip.AddrFrom4([4]byte(f[38:42]))
			s.mu.Lock()
			known := s.hosts[target]
			if binary.BigEndian.Uint16(f[20:]) == 1 {
				s.asked++
			}
			s.mu.Unlock()
			if operation := binary.BigEndian.Uint16(f[20:]); operation == 2 && target == visitor {
				s.mu.Lock()
				s.said++
				s.mu.Unlock()
			} else if operation == 1 && known {
				s.arp(2, target, netip.AddrFrom4([4]byte(f[28:32])), s.router)
			}
		case 0x0800:
			s.mu.Lock()
			s.got[netip.AddrFrom4([4]byte(f[30:34]))]++
			s.mu.Unlock()
		}
	}
}

// visitor is a host that checks whether the router is there.
var visitor = netip.MustParseAddr("10.99.0.8")

// arp sends a request (1), a reply (2), or what nobody has defined.
func (s *segment) arp(operation uint16, from, to netip.Addr, mac net.HardwareAddr) {
	var b bytes.Buffer
	b.Write(mac)
	b.Write(s.own)
	b.Write([]byte{8, 6, 0, 1, 8, 0, 6, 4, byte(operation >> 8), byte(operation)})
	b.Write(s.own)
	b.Write(from.AsSlice())
	b.Write(mac)
	b.Write(to.AsSlice())
	_, _ = s.conn.Write(b.Bytes())
}

// packet sends an empty UDP packet through the router.
func (s *segment) packet(from, to netip.Addr) {
	ip := []byte{0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0}
	ip = append(append(ip, from.AsSlice()...), to.AsSlice()...)
	sum := uint32(0)
	for i := 0; i < len(ip); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	binary.BigEndian.PutUint16(ip[10:], ^uint16(sum))
	f := append(append(append([]byte{}, s.router...), s.own...), 8, 0)
	f = append(append(f, ip...), 0x30, 0x39, 0, 9, 0, 8, 0, 0)
	_, _ = s.conn.Write(f)
}

// TestScan: while somebody scans a large network behind the router, or floods it with ARP,
// its hosts are found at once.
func TestScan(t *testing.T) {
	const mac = "52:54:00:00:09:01"
	s := plug(t, "127.0.0.1:18701", "127.0.0.1:18702", mac)
	v := boot(t, args(drive(installed(t)), nic("18700"), []string{"-netdev", "socket,id=lan,udp=127.0.0.1:18701,localaddr=127.0.0.1:18702", "-device", "virtio-net-pci,netdev=lan,mac=" + mac})...)
	v.configure(management("edge1"))
	c := remote(t, "18700")
	check(t, c.Load(ctx, "text", "merge", strings.NewReader("interfaces { eth1 { family inet { address 10.99.0.1/16; } } }")))
	check(t, c.Commit(ctx, api.CommitRequest{}))

	scanner := netip.MustParseAddr("10.99.0.9")
	next := 0
	reach := func() (tries int) {
		next++
		to := netip.AddrFrom4([4]byte{10, 99, byte(240 + next/250), byte(next%250 + 1)})
		s.mu.Lock()
		s.hosts[to] = true
		s.mu.Unlock()
		s.arp(1, to, netip.MustParseAddr("10.99.0.1"), s.router) // as hosts do before anything else
		for tries = 1; tries <= 100; tries++ {
			s.packet(scanner, to)
			time.Sleep(100 * time.Millisecond)
			s.mu.Lock()
			n := s.got[to]
			s.mu.Unlock()
			if n > 0 {
				break
			}
		}
		return tries
	}
	each := func(perSecond int, f func(n int)) (stop func()) {
		done := make(chan struct{})
		var running sync.WaitGroup
		running.Go(func() {
			for begin, n := time.Now(), 0; ; {
				select {
				case <-done:
					return
				case <-time.After(5 * time.Millisecond):
				}
				for ; n < int(time.Since(begin).Seconds()*float64(perSecond)); n++ {
					f(n)
				}
			}
		})
		return func() { close(done); running.Wait() }
	}
	hosts := func(what string) {
		t.Helper()
		time.Sleep(5 * time.Second)
		var tries []int
		for range 15 {
			tries = append(tries, reach())
		}
		if t.Logf("%s: packets until hosts were reached: %v", what, tries); slices.Max(tries) > 3 {
			t.Errorf("%s: hosts are found too late", what)
		}
	}
	stop := each(1000, func(n int) {
		n %= 50000
		s.packet(scanner, netip.AddrFrom4([4]byte{10, 99, byte(1 + n/250), byte(1 + n%250)}))
	})
	count := func() int {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.asked
	}
	hosts("scan")
	before, begin := count(), time.Now()
	time.Sleep(5 * time.Second)
	perSecond := float64(count()-before) / time.Since(begin).Seconds()
	if t.Logf("the router sends %.0f ARP requests per second", perSecond); perSecond < 10 || perSecond > 130 {
		t.Errorf("the router sends %.0f ARP requests per second, want up to 100", perSecond)
	}
	stop()
	// More than the router has to look at, and operations that nobody has defined.
	router, everybody := netip.MustParseAddr("10.99.0.1"), net.HardwareAddr{255, 255, 255, 255, 255, 255}
	stop = each(20000, func(n int) {
		s.arp(1, scanner, netip.MustParseAddr("10.99.0.200"), everybody)
		if n%4 == 0 {
			s.arp(uint16(3+n/4%65000), scanner, router, s.router)
		}
	})
	hosts("flood of ARP requests")
	s.mu.Lock()
	s.said = 0
	s.mu.Unlock()
	for range 20 {
		s.arp(1, visitor, router, s.router)
		time.Sleep(50 * time.Millisecond)
	}
	s.mu.Lock()
	said := s.said
	s.mu.Unlock()
	if t.Logf("answers of the router: %d of 20", said); said < 15 {
		t.Errorf("the router only answered %d of 20 requests during the flood", said)
	}
	stop()
	filters, err := client.Get[[]firewall.Filter](ctx, c, "/v1/firewall/filters", nil)
	check(t, err)
	dropped := uint64(0)
	for _, f := range filters {
		for _, x := range f.Terms {
			if f.Name == firewall.ControlPlane && x.Name == "arp" {
				dropped = x.Packets
			}
		}
	}
	if t.Logf("ARP packets dropped: %d", dropped); dropped < 1000 {
		t.Errorf("only %d ARP packets were dropped", dropped)
	}
}
