package bird

import (
	"context"
	"os/exec"
	"slices"
	"testing"
	"time"
)

func TestReason(t *testing.T) {
	for text, want := range map[string]string{
		"": "connecting",
		"Automatic shutdown: Route limit exceeded":     "prefix_limit",
		"Received: Maximum number of prefixes reached": "neighbor_prefix_limit",
		"Received: Administrative shutdown":            "neighbor_shutdown",
		"Received: Administrative reset":               "neighbor_closed",
		"Received: Hold timer expired":                 "hold_timer",
		"BGP Error: Hold timer expired":                "hold_timer",
		"BGP Error: Send hold timer expired":           "hold_timer",
		"BGP Error: Bad peer AS":                       "wrong_as",
		"Received: Bad peer AS":                        "wrong_as",
		"Received: Malformed AS_PATH":                  "neighbor_error",
		"Received: Unknown error 77.99":                "neighbor_error",
		"BGP Error: Malformed AS_PATH":                 "protocol_error",
		"Socket: Connection refused":                   "connection_refused",
		"Socket: Connection closed":                    "connection_lost",
		"Socket: Connection reset by peer":             "connection_lost",
		"Socket: Host is unreachable":                  "unreachable",
		"Socket: Operation timed out":                  "unreachable",
		"Socket: Something new":                        "other",
		"Error: Neighbor lost":                         "link_down",
		"Error: BFD session down":                      "bfd",
		"Error: No listening socket":                   "other",
	} {
		if got := (&Session{LastError: text}).Reason(); got != want {
			t.Errorf("%q: %s, want %s", text, got, want)
		}
	}
}

// TestRealReason: both sides of a session that exceeded a limit say so in the words of BIRD.
func TestRealReason(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	limited := start(t, `router id 1.1.1.1; protocol device {}
protocol bgp a { local 127.0.0.1 port 17911 as 65001; neighbor 127.0.0.2 port 17912 as 65002; multihop; ipv4 { import all; import limit 1 action disable; export none; }; }
protocol bgp b { local 127.0.0.1 port 17914 as 65001; neighbor 127.0.0.3 port 17913 as 65003; multihop; connect delay time 1; ipv4 { import all; export none; }; }`)
	sender := start(t, `router id 2.2.2.2; protocol device {} protocol static { ipv4; route 10.0.0.0/8 blackhole; route 11.0.0.0/8 blackhole; }
protocol bgp a { local 127.0.0.2 port 17912 as 65002; neighbor 127.0.0.1 port 17911 as 65001; multihop; connect delay time 1; connect retry time 1; error wait time 60, 60; ipv4 { import none; export all; }; }`)
	// The sender soon connects again, and then knows only that this was refused. So the reasons
	// need not be there at the same time.
	want := []string{"limited: " + ReasonPrefixLimit, "limited: " + ReasonRefused, "sender: " + ReasonPeerLimit}
	seen := map[string]bool{}
	for range 500 {
		for name, d := range map[string]Daemon{"limited": limited, "sender": sender} {
			l, _ := d.Sessions(context.Background())
			for _, s := range l {
				seen[name+": "+s.Reason()] = true
			}
		}
		if !slices.ContainsFunc(want, func(w string) bool { return !seen[w] }) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("seen %v, want %q", seen, want)
}
