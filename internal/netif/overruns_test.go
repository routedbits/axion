package netif

import (
	"testing"

	"github.com/vishvananda/netlink"
)

// TestOverruns: a packet that a card has lost counts once, whatever its driver calls it.
func TestOverruns(t *testing.T) {
	for driver, s := range map[string]netlink.LinkStatistics{
		"igc":   {RxFifoErrors: 7, RxMissedErrors: 5}, // 2 in the queues, 5 in the card
		"ixgbe": {RxMissedErrors: 7},
		"qede":  {RxFifoErrors: 7},
		"bnx2x": {RxOverErrors: 3, RxFifoErrors: 4},
	} {
		if n := overruns(&s); n != 7 {
			t.Errorf("%s: %d packets lost, not 7", driver, n)
		}
	}
}
