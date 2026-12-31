//go:build topology

package topology

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestGracefulRestart: BIRD of the router in the middle dies and comes back, and
// nobody notices, because the kernel goes on forwarding.
//
//	a --- b --- c
func TestGracefulRestart(t *testing.T) {
	n := start(t, map[string]string{
		"a": base(1, 12) + external(2, 12, ""),
		"b": base(2, 12, 23) + external(1, 12, "graceful-restart enable;") + external(3, 23, "graceful-restart enable;"),
		"c": base(3, 23) + external(2, 23, ""),
	}, link{"a:eth1", "b:eth1"}, link{"b:eth2", "c:eth1"})
	n.established("b", 4)
	n.reachesNetwork("a", 1, 3)

	results := make(chan string, 2)
	for _, x := range [][2]string{{"10.92.1.1", "10.92.3.1"}, {"2001:db8:9201::1", "2001:db8:9203::1"}} {
		go func() {
			b, _ := exec.Command("docker", "exec", prefix+"a", "ping", "-q", "-c", "300", "-i", "0.1", "-W", "1", "-I", x[0], x[1]).CombinedOutput()
			results <- string(b)
		}()
	}
	time.Sleep(3 * time.Second)
	docker(t, "exec", prefix+"b", "killall", "-9", "bird")
	time.Sleep(time.Second)
	n.established("b", 4)
	for range 2 {
		out, received := <-results, 0
		if _, after, ok := strings.Cut(out, "transmitted, "); ok {
			_, _ = fmt.Sscan(after, &received)
		}
		if received < 297 {
			t.Errorf("packets were lost:\n%s", out)
		}
	}
	n.reachesNetwork("a", 1, 3)
}
