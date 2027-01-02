package bird

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestRangeDuringCommit: hosts of a listen range connect while a commit removes or adds a protocol with
// many routes. The commits finish as usual, and the next host becomes a neighbor right afterwards.
func TestRangeDuringCommit(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	var routes strings.Builder // takes a while to remove, during which the commit waits
	for i := range 20_000 {
		fmt.Fprintf(&routes, "route 10.%d.%d.0/24 blackhole;\n", i>>8, i&255)
	}
	conf := func(static bool) string {
		c := `router id 1.1.1.1; protocol device {} protocol bgp a { local port 17907 as 65001; neighbor range 127.0.0.0/8 as 65002; dynamic name "a_"; multihop; ipv4 { import all; export none; }; }` + "\n"
		if static {
			c += "protocol static { ipv4; " + routes.String() + "}\n"
		}
		return c
	}
	hosts := 0
	// A new host connects, and waits for an answer.
	connect := func(wait time.Duration) error {
		hosts++
		dialer := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 1, byte(hosts>>8), byte(hosts))}}
		c, err := dialer.Dial("tcp", "127.0.0.1:17907")
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(wait))
		_, err = c.Read(make([]byte, 19))
		return err
	}
	d := start(t, conf(true))
	d.StartTimeout = 10 * time.Second
	for commit := range 6 {
		if err := d.Configure(t.Context(), conf(commit%2 == 1)); err != nil {
			t.Fatalf("commit %d: %v", commit, err)
		}
		for begin := time.Now(); ; {
			_ = connect(5 * time.Millisecond)
			busy := false
			if err := d.session(t.Context(), func(ask asker) (err error) { busy, err = reconfiguring(ask); return err }); err != nil {
				t.Fatal(err)
			}
			if !busy {
				break
			}
			if time.Since(begin) > 10*time.Second {
				t.Fatalf("commit %d did not end", commit)
			}
		}
		if err := connect(5 * time.Second); err != nil {
			t.Fatalf("a host after commit %d: %v", commit, err)
		}
	}
}
