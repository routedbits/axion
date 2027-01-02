package netif

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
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
	// arriving sends until a rate has been reached in one second, and returns the best second
	// and the average. Writes wait while the queue is full, but on a busy machine this test
	// may not get the time to keep it full.
	arriving := func(enough float64) (best, all float64) {
		first, begin := link(t, k, "eth9").RxBytes, time.Now()
		for best < enough && time.Since(begin) < 30*time.Second {
			before, start := link(t, k, "eth9").RxBytes, time.Now()
			for packet := make([]byte, 1400); time.Since(start) < time.Second; {
				_, _ = c.Write(packet)
			}
			now := link(t, k, "eth9").RxBytes
			best = max(best, float64(now-before)*8/time.Since(start).Seconds())
			all = float64(now-first) * 8 / time.Since(begin).Seconds()
		}
		return best, all
	}
	if best, all := arriving(5e6); best < 5e6 || all > 10e6 {
		t.Errorf("%.0f bit/s arrived, %.0f in the best second, the limit is 8,000,000", all, best)
	}
	if s := link(t, k, "eth8").Shaping; s.Dropped == 0 {
		t.Errorf("nothing was dropped: %+v", s)
	}
	must(t, k.SetShaping("eth8", 0))
	if s := link(t, k, "eth8").Shaping; s != nil {
		t.Errorf("still shaped: %+v", s)
	}
	if best, _ := arriving(30e6); best < 30e6 {
		t.Errorf("only %.0f bit/s without a limit", best)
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
		for end := time.Now().Add(30 * time.Second); classes()[want].Packets == before; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("DSCP %d is not %s: %+v", dscp, want, classes())
			}
		}
	}
	// The queue is filled at once, and measured only until the first of its classes is empty.
	// Traffic that is sent meanwhile would leave gaps on a busy machine, which others may use.
	normal, background, voice := dial(0), dial(8), dial(46)
	for _, c := range []*net.UDPConn{normal, background} {
		raw, err := c.SyscallConn()
		must(t, err)
		must(t, raw.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUFFORCE, 4<<20) }))
		must(t, err)
	}
	measure := func() error {
		for classes()["normal"].Queued+classes()["background"].Queued > 0 {
			time.Sleep(10 * time.Millisecond) // from the last time
		}
		for i := range 800 {
			_, err := normal.Write(make([]byte, 1400))
			must(t, err)
			if i%4 == 0 {
				_, err := background.Write(make([]byte, 1400))
				must(t, err)
			}
		}
		before := classes()
		after, calls := before, uint64(0)
		for now := before; now["normal"].Queued > 0 && now["background"].Queued > 0; now = classes() {
			after = now
			_, err := voice.Write(make([]byte, 160))
			must(t, err)
			calls++
			time.Sleep(15 * time.Millisecond)
		}
		left := func(class string) uint64 {
			const frame = 1400 + 8 + 20 + 14
			out := func(c ShapingClass) uint64 { return c.Bytes - c.Queued - c.Dropped*frame }
			return out(after[class]) - out(before[class])
		}
		normal, background, v := left("normal"), left("background"), classes()["voice"]
		t.Logf("%d bytes of normal traffic, %d in the background, %d calls, voice %+v", normal, background, calls, v)
		// The kernel sends packets of its own in this class, too.
		if v.Packets-before["voice"].Packets < calls || v.Dropped > 0 {
			t.Fatalf("voice: %+v, before %+v", v, before["voice"])
		}
		switch {
		case calls < 10 || normal < 200_000:
			return errors.New("too little was measured")
		case v.Delay > 20*time.Millisecond:
			return fmt.Errorf("voice: %+v", v)
		case normal < 10*background || background == 0:
			return fmt.Errorf("%d bytes of normal traffic, background %d", normal, background)
		}
		return nil
	}
	var err error
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); {
		if err = measure(); err == nil {
			return
		}
	}
	t.Error(err)
}
