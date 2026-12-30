package netif

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

func TestWatchCards(t *testing.T) {
	k := requireNamespace(t)
	cable := func(a, b string) {
		t.Helper()
		must(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}, PeerName: b}))
		t.Cleanup(func() { _ = k.Delete(a) })
	}
	cable("eth50", "eth51") // exists already
	ctx, cancel := context.WithCancel(context.Background())
	got, ended := make(chan []string, 10), make(chan error, 1)
	go func() {
		ended <- WatchCards(ctx, func(n []string) {
			// Tests of other packages make cards in the meantime.
			n = slices.DeleteFunc(slices.Clone(n), func(name string) bool { return !strings.HasPrefix(name, "eth5") })
			if len(n) > 0 {
				got <- n
			}
		})
	}()
	time.Sleep(200 * time.Millisecond)

	must(t, k.SetUp("eth50", true)) // a change is not a new card
	must(t, k.Create("dum50", Dummy))
	t.Cleanup(func() { _ = k.Delete("dum50") })
	cable("eth52", "eth53")
	select {
	case n := <-got:
		slices.Sort(n)
		if !slices.Equal(n, []string{"eth52", "eth53"}) {
			t.Errorf("reported %v", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("new cards not reported")
	}
	must(t, rename([]Card{{"eth52", "x"}}, []Card{{"eth54", "x"}}))
	t.Cleanup(func() { _ = k.Delete("eth54") })
	if n := <-got; n[len(n)-1] != "eth54" {
		t.Errorf("reported %v", n)
	}
	cancel()
	must(t, <-ended)
	if len(got) != 0 {
		t.Errorf("reported again: %v", <-got)
	}
}
