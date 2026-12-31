//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/health"
	"github.com/routedbits/axion/internal/memguard"
	"github.com/routedbits/axion/test/feed"
	"github.com/routedbits/axion/test/rtr"
)

func setting(name string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return n
	}
	return def
}

// TestFullTable sends the whole internet to a small machine: AXION_MEMORY is
// its size in MiB, AXION_FEEDS the number of neighbors with a full table. It is
// for measurements by hand: no machine has to hold a certain table, but each has
// to survive one that is too large, see TestTooLittleMemory.
func TestFullTable(t *testing.T) {
	if os.Getenv("AXION_MEMORY") == "" && os.Getenv("AXION_FEEDS") == "" {
		t.Skip("needs AXION_MEMORY or AXION_FEEDS")
	}
	feeds := setting("AXION_FEEDS", 1)
	v, c := fullTable(t, "18491", "full1", "", setting("AXION_MEMORY", 1024), feeds)
	begin := time.Now()

	want := uint64(feed.Internet.IPv4 + feed.Internet.IPv6)
	all := want * uint64(feeds)
	var routes, installed uint64
	for end := time.Now().Add(30 * time.Minute); time.Now().Before(end) && (installed < want || routes < all); time.Sleep(5 * time.Second) {
		m, err := client.Get[memguard.Status](ctx, c, "/v1/system/memory", nil)
		check(t, err)
		t.Logf("after %v: stalled %.0f %%", time.Since(begin).Round(time.Second), m.Stalled)
		if m.Stops > 0 {
			t.Fatalf("BGP was stopped: %+v", m)
		}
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

// fullTable boots a router that begins to load full tables. options are further
// routing options.
func fullTable(t *testing.T, port, name, options string, memory, feeds int) (*vm, *client.Client) {
	t.Helper()
	conf := "routing-options { router-id 10.0.2.15; autonomous-system 65000; " + options + ` }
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
	v.configure(management(name))
	c := remote(t, port)
	check(t, c.Load(ctx, "text", "merge", strings.NewReader(conf+"} } }")))
	check(t, c.Commit(ctx, api.CommitRequest{}))
	return v, c
}

// TestTooLittleMemory: neither a table nor RPKI data that does not fit may freeze
// the machine, or make BIRD start again and again.
func TestTooLittleMemory(t *testing.T) {
	origins := make([]rtr.Origin, 300_000)
	for i := range origins {
		origins[i] = rtr.Origin{Prefix: fmt.Sprintf("%d.%d.%d.0/24", 20+i>>16, i>>8&255, i&255), Max: 24, AS: 65000}
	}
	// QEMU connects 10.0.2.2 with this machine.
	rpki := fmt.Sprintf("rpki { server a { address 10.0.2.2; port %d; } }", rtr.Serve(t, 1, origins).Port())
	_, c := fullTable(t, "18495", "small1", rpki, setting("AXION_SMALL_MEMORY", 256), 1)
	begin := time.Now()
	since := func() time.Duration { return time.Since(begin).Round(time.Second) }
	state := func() (st memguard.Status, err error) {
		short, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		at := time.Now()
		st, err = client.Get[memguard.Status](short, c, "/v1/system/memory", nil)
		t.Logf("after %v: stalled %.0f %%, held until %v, error %v, answer took %v", since(), st.Stalled, st.HeldUntil, err, time.Since(at).Round(time.Millisecond))
		return st, err
	}
	var st memguard.Status
	for st.HeldUntil.IsZero() {
		if since() > 3*time.Minute {
			t.Fatal("BGP was not stopped")
		}
		time.Sleep(2 * time.Second)
		if s, err := state(); err == nil {
			st = s
		}
	}
	time.Sleep(10 * time.Second) // BIRD starts again
	for range 5 {
		if _, err := state(); err != nil {
			t.Errorf("not usable: %v", err)
		}
	}
	i, err := client.Get[api.Info](ctx, c, "/v1/system", nil)
	check(t, err)
	t.Logf("%d of %d MiB available", i.MemoryFree>>20, i.MemoryTotal>>20)
	if i.MemoryFree < i.MemoryTotal/4 {
		t.Error("the memory was not freed")
	}
	// BIRD is busy at first: the kernel still has routes of the one before.
	unhealthy := func(s health.Service) bool { return !s.Healthy }
	for end := time.Now().Add(3 * time.Minute); ; time.Sleep(5 * time.Second) {
		l, err := client.Get[[]health.Service](ctx, c, "/v1/services", nil)
		check(t, err)
		if !slices.ContainsFunc(l, unhealthy) {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("services %+v", l)
		}
	}
	process := func() int {
		l, err := client.Get[[]health.Service](ctx, c, "/v1/services", nil)
		check(t, err)
		return l[slices.IndexFunc(l, func(s health.Service) bool { return s.Name == health.Bird })].PID
	}
	before := process()
	time.Sleep(20 * time.Second)
	if now := process(); now != before {
		t.Errorf("BIRD has started again, process %d after %d", now, before)
	}
}
