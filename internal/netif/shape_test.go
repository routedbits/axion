package netif

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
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
