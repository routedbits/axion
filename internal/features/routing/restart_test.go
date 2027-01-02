package routing

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/bird"
)

// TestRestartWhileConnecting: neighbors may connect at any time, also while commits restart, disable
// or remove them. Afterwards, they get an answer as before.
func TestRestartWhileConnecting(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("bird is not installed (make test)")
	}
	// Half of the addresses are neighbors, the others are in a range. Counting routes keeps BIRD busy.
	const addresses, routes = 20, 20000
	var static strings.Builder
	static.WriteString("protocol static many { ipv4 { table master4; };\n")
	for i := range routes {
		fmt.Fprintf(&static, "route 100.64.%d.%d/32 blackhole;\n", i>>8, i&255)
	}
	static.WriteString("}\n")
	conf := func(hold int, more string) string {
		var b strings.Builder
		for i := range addresses / 2 {
			fmt.Fprintf(&b, "neighbor 127.0.1.%d { passive; %s }\n", i+1, more)
		}
		return withoutKernel(Render(parse(t, fmt.Sprintf(`routing-options { router-id 192.0.2.1; autonomous-system 65000; }
protocols { bgp { group g { type external; multihop 2; peer-as 65010; hold-time %d; listen-range 127.0.1.0/24;
%s } } }`, hold, b.String())))) + static.String()
	}
	d := run(t, conf(90, ""))
	eventually(t, "answer", "", func() string {
		if _, err := d.Summary(t.Context()); err != nil {
			return err.Error()
		}
		return ""
	})
	connect := func(i int) (*net.TCPConn, error) {
		// A connection that BIRD has no room for would wait for a second.
		from := net.Dialer{Timeout: 10 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 1, byte(i))}}
		c, err := from.DialContext(t.Context(), "tcp", "127.0.0.1:179")
		if err != nil {
			return nil, err
		}
		_ = c.(*net.TCPConn).SetLinger(0) // leaves nothing behind in the kernel
		return c.(*net.TCPConn), nil
	}
	connecting, stop := context.WithCancel(t.Context())
	defer stop()
	again := func(f func()) {
		go func() {
			for connecting.Err() == nil {
				f()
			}
		}()
	}
	for n := range 4 {
		i := n
		again(func() {
			if c, err := connect(1 + i%addresses); err == nil {
				_ = c.Close()
			}
			i += 4
		})
	}
	again(func() { _, _ = d.Routes(t.Context(), bird.RouteQuery{Count: true}) })
	for i := range 25 {
		if err := d.Configure(t.Context(), conf(90+i%3, []string{"", "disable;"}[i/2%2])); err != nil {
			t.Fatalf("commit %d: %v", i, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	for _, i := range []int{1, addresses} {
		eventually(t, fmt.Sprintf("answer to 127.0.1.%d", i), "OPEN", func() string {
			c, err := connect(i)
			if err != nil {
				return err.Error()
			}
			defer func() { _ = c.Close() }()
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			var header [19]byte
			if _, err := c.Read(header[:]); err != nil {
				return err.Error()
			}
			return map[byte]string{1: "OPEN"}[header[18]]
		})
	}
}
