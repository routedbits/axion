package names

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		answers := map[string][]netip.Addr{}
		var log strings.Builder
		changes := 0
		c := New(slog.New(slog.NewTextHandler(&log, nil)), func(_ context.Context, _, name string) ([]netip.Addr, error) {
			if l := answers[name]; l != nil {
				return append([]netip.Addr{}, l...), nil
			}
			return nil, errors.New("no answer")
		})
		c.Changed = func() { changes++ }
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { c.Run(ctx); close(done) }()
		check := func(when, want string, wantChanges int) {
			t.Helper()
			synctest.Wait()
			got := ""
			if a := c.Address("cache.example.net"); a.IsValid() {
				got = a.String()
			}
			if got != want || changes != wantChanges {
				t.Errorf("%s: %q after %d changes, want %q after %d", when, got, changes, want, wantChanges)
			}
		}
		a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")

		c.Configure([]string{"cache.example.net"})
		check("no DNS", "", 0)
		time.Sleep(3 * retry)
		if n := strings.Count(log.String(), "cannot look up"); n != 1 {
			t.Errorf("%d messages for one problem", n)
		}
		answers["cache.example.net"] = []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.1"), b}
		time.Sleep(retry)
		check("DNS came", "192.0.2.1", 1)
		c.Configure([]string{"cache.example.net"}) // applied again
		answers["cache.example.net"] = []netip.Addr{b, a}
		time.Sleep(refresh)
		check("another order", "192.0.2.1", 1)
		delete(answers, "cache.example.net")
		time.Sleep(refresh)
		check("DNS went", "192.0.2.1", 1)
		answers["cache.example.net"] = []netip.Addr{b}
		time.Sleep(retry)
		check("moved", "2001:db8::1", 2)

		answers["other.example.net"] = []netip.Addr{a}
		c.Configure([]string{"other.example.net"})
		check("removed", "", 3)
		if got := c.Address("other.example.net"); got != a {
			t.Errorf("a new name has to wait: %v", got)
		}
		cancel()
		<-done
	})
}
