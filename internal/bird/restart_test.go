package bird

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestSlowReaderWhileRestarting: a client that reads slowly does not hold up the next commit, also if it
// asks for the routes of a neighbor that a commit has just restarted. Its answer is complete.
func TestSlowReaderWhileRestarting(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	static := func(net, routes int) string {
		var b strings.Builder
		for i := range routes {
			fmt.Fprintf(&b, "route %d.%d.%d.0/24 blackhole;\n", net, i>>8, i&255)
		}
		return "protocol static { ipv4; " + b.String() + "}\n"
	}
	// The answer about the table is larger than what fits between BIRD and a client.
	const routes, received = 20_000, 1000
	table := static(10, routes)
	conf := func(hold int) string {
		return fmt.Sprintf(`router id 1.1.1.1; protocol device {} ipv4 table master4; ipv6 table master6; %s
protocol bgp a { local 127.0.0.1 port 17905 as 65001; neighbor 127.0.0.2 port 17906 as 65002; multihop; hold time %d; connect delay time 1; connect retry time 1; error wait time 1, 1;
  ipv4 { import table on; import all; export none; }; }`, table, hold)
	}
	d := start(t, conf(100))
	start(t, `router id 2.2.2.2; protocol device {} `+static(11, received)+`
protocol bgp b { local 127.0.0.2 port 17906 as 65002; neighbor 127.0.0.1 port 17905 as 65001; multihop; connect delay time 1; connect retry time 1; error wait time 1, 1; ipv4 { import none; export all; }; }`)
	wait := func() error {
		return d.session(t.Context(), func(ask asker) error { return settled(t.Context(), ask) })
	}
	for round := range 2 {
		for start := time.Now(); ; time.Sleep(50 * time.Millisecond) {
			p, err := d.Routes(t.Context(), RouteQuery{Count: true})
			if err == nil && p.Total == routes+received {
				break
			}
			if time.Since(start) > 20*time.Second {
				t.Fatalf("%d routes, %v", p.Total, err)
			}
		}
		if err := wait(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(d.Config, []byte(conf(101+2*round)), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := net.Dial("unix", d.Socket)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		// Both at once, so that the neighbor is still about to stop.
		if _, err := fmt.Fprint(c, "configure\nshow route table master4 import table a.ipv4 all\n"); err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(c)
		for _, what := range []string{"greeting", "commit"} {
			if err := readReply(r, func(line) bool { return true }); err != nil {
				t.Fatalf("%s: %v", what, err)
			}
		}
		if err := wait(); err != nil {
			t.Fatalf("the commit: %v", err)
		}
		if err := d.Configure(t.Context(), conf(102+2*round)); err != nil {
			t.Fatal(err)
		}
		begin := time.Now()
		if err := wait(); err != nil || time.Since(begin) > 5*time.Second {
			t.Fatalf("the next commit took %v: %v", time.Since(begin), err)
		}
		if err := readReply(r, func(line) bool { return true }); err != nil {
			t.Errorf("the answer to the slow client: %v", err)
		}
	}
}
