package netif

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestShapingLimitsTraffic measures that the kernel keeps to the rate.
func TestShapingLimitsTraffic(t *testing.T) {
	k := requireNamespace(t)
	must(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth8"}, PeerName: "eth9"}))
	t.Cleanup(func() { _ = k.Delete("eth8") })
	must(t, k.SetUp("eth8", true))
	must(t, k.SetUp("eth9", true))
	if s := link(t, k, "eth8").Shaping; s != nil {
		t.Errorf("shaped from the start: %+v", s)
	}
	must(t, k.SetShaping("eth8", 1e9))
	must(t, k.SetShaping("eth8", 8e6)) // a change of the rate
	if s := link(t, k, "eth8").Shaping; s == nil || s.Rate != 8e6 {
		t.Fatalf("shaping = %+v", s)
	}
	if s := link(t, k, "eth9").Shaping; s != nil {
		t.Errorf("the other end is shaped: %+v", s)
	}
	must(t, k.AddAddress("eth8", netip.MustParsePrefix("10.9.9.1/24")))
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(10, 9, 9, 255), Port: 9})
	must(t, err)
	defer c.Close()
	// Writes wait while the queue is full.
	arriving := func() float64 {
		before, start := link(t, k, "eth9").RxBytes, time.Now()
		for packet := make([]byte, 1400); time.Since(start) < 2*time.Second; {
			_, _ = c.Write(packet)
		}
		return float64(link(t, k, "eth9").RxBytes-before) * 8 / time.Since(start).Seconds()
	}
	if bits := arriving(); bits < 5e6 || bits > 10e6 {
		t.Errorf("%.0f bit/s arrived, the limit is 8,000,000", bits)
	}
	if s := link(t, k, "eth8").Shaping; s.Dropped == 0 {
		t.Errorf("nothing was dropped: %+v", s)
	}
	must(t, k.SetShaping("eth8", 0))
	if s := link(t, k, "eth8").Shaping; s != nil {
		t.Errorf("still shaped: %+v", s)
	}
	if bits := arriving(); bits < 30e6 {
		t.Errorf("only %.0f bit/s without a limit", bits)
	}
}

// TestShapingClasses: a full line does not hold up what is important.
func TestShapingClasses(t *testing.T) {
	k := requireNamespace(t)
	must(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth8"}, PeerName: "eth9"}))
	t.Cleanup(func() { _ = k.Delete("eth8") })
	must(t, k.SetUp("eth8", true))
	must(t, k.SetUp("eth9", true))
	must(t, k.SetShaping("eth8", 8e6))
	must(t, k.AddAddress("eth8", netip.MustParsePrefix("10.9.9.1/24")))
	dial := func(dscp int) *net.UDPConn {
		t.Helper()
		c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(10, 9, 9, 255), Port: 9})
		must(t, err)
		t.Cleanup(func() { _ = c.Close() })
		raw, err := c.SyscallConn()
		must(t, err)
		must(t, raw.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TOS, dscp<<2) }))
		must(t, err)
		return c
	}
	classes := func() map[string]ShapingClass {
		t.Helper()
		out := map[string]ShapingClass{}
		for _, c := range link(t, k, "eth8").Shaping.Classes {
			out[c.Name] = c
		}
		return out
	}
	for dscp, want := range map[int]string{0: "normal", 8: "background", 1: "background", 34: "video", 26: "video", 46: "voice", 48: "voice"} {
		before := classes()[want].Packets
		_, err := dial(dscp).Write([]byte("x"))
		must(t, err)
		for end := time.Now().Add(time.Second); classes()[want].Packets == before; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("DSCP %d is not %s: %+v", dscp, want, classes())
			}
		}
	}
	before := classes()
	var bulk sync.WaitGroup
	start := time.Now()
	for _, c := range []*net.UDPConn{dial(8), dial(8), dial(8), dial(0), dial(0), dial(0)} {
		bulk.Go(func() {
			for time.Since(start) < 2*time.Second {
				_, _ = c.Write(make([]byte, 1400))
			}
		})
	}
	const calls = 100
	voice := dial(46)
	for range calls {
		time.Sleep(15 * time.Millisecond)
		_, err := voice.Write(make([]byte, 160))
		must(t, err)
	}
	time.Sleep(50 * time.Millisecond)
	after := classes()
	bulk.Wait()
	if v := after["voice"]; v.Packets-before["voice"].Packets != calls || v.Dropped > 0 || v.Delay > 20*time.Millisecond {
		t.Errorf("voice: %+v, before %+v", v, before["voice"])
	}
	left := func(class string) uint64 {
		const frame = 1400 + 8 + 20 + 14
		return after[class].Bytes - after[class].Queued - after[class].Dropped*frame - before[class].Bytes
	}
	normal, background := left("normal"), left("background")
	t.Logf("%d bytes of normal traffic, %d in the background, voice %+v", normal, background, after["voice"])
	if normal < 10*background || background == 0 || after["normal"].Dropped == 0 {
		t.Errorf("%d bytes of normal traffic, background %d", normal, background)
	}
}
