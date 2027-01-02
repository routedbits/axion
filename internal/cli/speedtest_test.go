package cli

import (
	"testing"

	"github.com/routedbits/axion/internal/apitest"
)

func TestShowSpeedTest(t *testing.T) {
	r := newRig(t)
	r.contains(r.run("show speed-test"), "State:             waiting for tests\nInstance:          red\nPort:              5201\nMaximum duration:  60 seconds\nBitrate limit:     1.00 Gbps\n",
		"\n2027-01-02 14:05:00 UTC from 2001:db8::9\n  Result:  UDP, 10 seconds, received 938.00 Mbps, sent 941.00 Mbps\n", "Error:   total required bandwidth is larger than server limit", "from an unknown address\n  Error:  client's")
}

func TestSpeedTest(t *testing.T) {
	r := newRig(t)
	r.contains(r.run("request speed-test 192.0.2.9"), "Testing 192.0.2.9 port 5201 with TCP for 10 seconds\n",
		"Seconds         Sent     Received  Retransmits\n", "0-1        1.00 Gbps            -  3\n", "Total      1.00 Gbps            -  3\n")
	r.contains(r.run("request speed-test 2001:db8::9 udp bitrate 100m bidirectional streams 4 duration 2 port 99 source 2001:db8::1"),
		"Testing 2001:db8::9 port 99 with UDP for 2 seconds\n", "1-2        1.00 Gbps    1.00 Gbps  10 of 2000 (0.50%), jitter 0.25 ms\n")
	if o := r.Tested; !o.Both || o.Streams != 4 || o.Bitrate != 100e6 || o.Source.String() != "2001:db8::1" {
		t.Errorf("options %+v", o)
	}
	r.contains(r.run("request speed-test 192.0.2.9 reverse"), "0-1                -    1.00 Gbps  3\n")
	for line, want := range map[string]string{
		"": "usage", "x duration 61": "from 1 to 60", "x streams 9": "from 1 to 8", "x bitrate fast": "not a bandwidth",
		"192.0.2.9 udp": "needs a bitrate", "192.0.2.9 reverse bidirectional": "either", "224.0.0.1": "cannot be tested",
		"fe80::1": "link-local", "192.0.2.9 source 2001:db8::1": "families", "192.0.2.9 vrf nope": "no routing instance",
		"host.example": "no DNS here", apitest.Slow.String(): "another speed test is running",
	} {
		r.fails("request speed-test "+line, want)
	}
}
