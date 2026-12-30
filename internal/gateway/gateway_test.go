package gateway

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/probe"
	"github.com/routedbits/axion/internal/testutil"
)

var quiet = slog.New(slog.DiscardHandler)

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 150 {
		if ok() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal(what)
}

// TestRealPings asks an address that disappears and comes back.
func TestRealPings(t *testing.T) {
	testutil.RequireNamespace(t)
	k := netif.Kernel{}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(k.Create("gw0", netif.Dummy))
	t.Cleanup(func() { _ = k.Delete("gw0") })
	must(k.SetUp("gw0", true))
	for _, a := range []string{"10.78.0.2/24", "2001:db8:78::2/64"} {
		t.Run(a, func(t *testing.T) {
			p := netip.MustParsePrefix(a)
			must(k.AddAddress("gw0", p))
			tr, changes := New(quiet), atomic.Int32{}
			tr.Changed = func(context.Context) error { changes.Add(1); return nil }
			c := Check{Address: p.Addr(), Interval: 100 * time.Millisecond, Failures: 3, Successes: 3}
			go tr.Run(t.Context())
			tr.Configure([]Check{c})
			eventually(t, "no answers", func() bool { s := tr.Status()[0]; return s.Sent-s.Lost > 5 })
			if tr.Down(c) || changes.Load() != 0 {
				t.Error("it counts as down although it answers")
			}
			must(k.DelAddress("gw0", p))
			eventually(t, "not noticed that it is gone", func() bool { return tr.Down(c) && changes.Load() == 1 })
			must(k.AddAddress("gw0", p))
			eventually(t, "not noticed that it is back", func() bool { return !tr.Down(c) && changes.Load() == 2 })
		})
	}
}

// TestInterfaceIsMissing: a gateway that cannot even be asked is down, and
// changes that fail are tried again.
func TestInterfaceIsMissing(t *testing.T) {
	tr, calls := New(quiet), atomic.Int32{}
	tr.Probe = func(context.Context, probe.Options, func(probe.Result) error) error {
		return errors.New("no such device")
	}
	tr.Changed = func(context.Context) error {
		if calls.Add(1) == 1 {
			return errors.New("BIRD does not answer")
		}
		return nil
	}
	c := Check{Interface: "eth9", Address: netip.MustParseAddr("fe80::1"), Interval: 10 * time.Millisecond, Failures: 3, Successes: 3}
	tr.Configure([]Check{c})
	go tr.Run(t.Context())
	eventually(t, "it counts as up", func() bool { return tr.Down(c) })
	eventually(t, "not tried again", func() bool { return calls.Load() == 2 })
	tr.Configure([]Check{c}) // a commit that changes something else
	if !tr.Down(c) {
		t.Error("its state is lost")
	}
	tr.Configure(nil)
	if tr.Down(c) || len(tr.Status()) != 0 {
		t.Error("it is still watched")
	}
}
