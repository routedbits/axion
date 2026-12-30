//go:build e2e

package e2e

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jvoss/axion/internal/api"
	"github.com/jvoss/axion/internal/bird"
	"github.com/jvoss/axion/internal/client"
	"github.com/jvoss/axion/internal/health"
	"github.com/jvoss/axion/test/feed"
)

func setting(name string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return n
	}
	return def
}

// TestFullTable sends the whole internet to a small machine: AXION_MEMORY is
// its size in MiB, AXION_FEEDS the number of neighbors with a full table.
func TestFullTable(t *testing.T) {
	const port = "18491"
	memory, feeds := setting("AXION_MEMORY", 1024), setting("AXION_FEEDS", 1)
	conf := `routing-options { router-id 10.0.2.15; autonomous-system 65000; }
interfaces { eth0 { family inet6 { address fec0::15/64; } } }
policy-options { policy-statement ALL { term all { then accept; } } policy-statement NONE { term all { then reject; } } }
protocols { bgp { group transit { type external; import ALL; export NONE; family inet; family inet6;
`
	card := nic(port)
	for i := range feeds {
		table := feed.Internet
		table.Seed, table.AS, table.Router[3] = int64(i+1), table.AS+uint32(i), byte(100+i)
		l, err := net.Listen("tcp", "127.0.0.1:0")
		check(t, err)
		t.Cleanup(func() { _ = l.Close() })
		go table.Serve(l)
		// QEMU answers for this address and connects it with the listener.
		address := fmt.Sprintf("10.0.2.%d", table.Router[3])
		card[1] += fmt.Sprintf(",guestfwd=tcp:%s:179-cmd:nc 127.0.0.1 %d", address, l.Addr().(*net.TCPAddr).Port)
		conf += fmt.Sprintf("neighbor %s { peer-as %d; }\n", address, table.AS)
	}
	v := boot(t, args([]string{"-m", strconv.Itoa(memory)}, drive(installed(t)), card)...)
	v.configure(management("full1"))
	c := remote(t, port)
	check(t, c.Load(ctx, "text", "merge", strings.NewReader(conf+"} } }")))
	begin := time.Now()
	check(t, c.Commit(ctx, api.CommitRequest{}))

	want := uint64(feed.Internet.IPv4 + feed.Internet.IPv6)
	all := want * uint64(feeds)
	var routes, installed uint64
	for end := time.Now().Add(30 * time.Minute); time.Now().Before(end) && (installed < want || routes < all); time.Sleep(5 * time.Second) {
		s, err := client.Get[bird.Summary](ctx, c, "/v1/routes/summary", nil)
		if err != nil {
			t.Logf("after %v: %v", time.Since(begin).Round(time.Second), err)
			continue
		}
		i, err := client.Get[api.Info](ctx, c, "/v1/system", nil)
		check(t, err)
		t.Logf("after %v: %d routes, %d in the kernel, %d MiB available, %d MiB swapped", time.Since(begin).Round(time.Second), routes, installed, i.MemoryFree>>20, (i.SwapTotal-i.SwapFree)>>20)
		routes, installed = 0, 0
		for _, x := range s.Tables {
			routes += x.Routes
			installed += x.Installed
		}
	}
	t.Logf("%d routes, %d in the kernel after %v", routes, installed, time.Since(begin).Round(time.Second))
	if installed < want || routes < all {
		t.Errorf("want %d and %d", all, want)
	}
	time.Sleep(20 * time.Second)
	i, err := client.Get[api.Info](ctx, c, "/v1/system", nil)
	check(t, err)
	t.Logf("memory: %d of %d MiB available, %d MiB swapped out (before compression)", i.MemoryFree>>20, i.MemoryTotal>>20, (i.SwapTotal-i.SwapFree)>>20)
	l, err := client.Get[[]health.Service](ctx, c, "/v1/services", nil)
	check(t, err)
	for _, s := range l {
		t.Logf("%s: %d MiB resident, %d MiB swapped, %d restarts, %.0f s of CPU time", s.Name, s.Memory>>20, s.Swapped>>20, s.Restarts, s.CPU)
		if s.Restarts > 0 || !s.Healthy {
			t.Errorf("service %+v", s)
		}
	}
	v.send("exit\rexit\r") // of the session that configured the machine
	v.console()
	v.send("admin\r")
	v.expect("Password: ")
	v.send(password + "\r")
	v.expect("BGP sessions")
	v.expect("admin@full1> ")
}
