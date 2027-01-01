package maintenance

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/netif"
)

// router is one with two neighbors. That in the instance cannot send its routes again.
type router struct {
	calls []string
	err   error
}

func (r *router) Sessions(context.Context) ([]*bird.Session, error) {
	refresh := []*bird.Capability{{Name: "Route refresh"}}
	return []*bird.Session{
		{Neighbor: "192.0.2.1", State: "Established", Capabilities: refresh, Families: []*bird.Family{{Active: 2, Exported: 3}, {Active: 5, Exported: 1}}},
		{Neighbor: "fe80::1%eth1", Instance: "red", State: "Established"},
		{Neighbor: "198.51.100.1", State: "Active"},
	}, nil
}

func (r *router) Shutdown(_ context.Context, instance, neighbor, text string) error {
	r.calls = append(r.calls, fmt.Sprintf("shutdown %s %s %s", instance, neighbor, text))
	return nil
}

func manager(file string, r *router) *Manager {
	m := &Manager{File: file, Log: slog.New(slog.DiscardHandler), Routing: r,
		Links: func() ([]netif.Link, error) {
			return []netif.Link{{Name: "eth0", Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.9/24")}, Rates: &netif.Rates{RxBits: 7}},
				{Name: "eth1", Instance: "red"}}, nil
		},
		Find: func(t Target) (Target, error) {
			if t.Neighbor == "203.0.113.1" {
				return t, errors.New("no such neighbor")
			}
			return t, nil
		}}
	m.Apply = func(context.Context) error { r.calls = append(r.calls, "apply"); return r.err }
	return m
}

func TestMaintenance(t *testing.T) {
	file := filepath.Join(t.TempDir(), "maintenance.json")
	r, ctx := &router{}, t.Context()
	m := manager(file, r)
	m.Load() // there is nothing yet
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	all, red := Target{}, Target{"red", "fe80::1%eth1"}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(m.Start(ctx, all, "new fans", time.Hour))
	check(m.Start(ctx, red, "", 0))
	now = now.Add(time.Minute)
	check(m.Shutdown(ctx, red))
	want := []Work{
		{Target: all, Text: "new fans", Since: now.Add(-time.Minute), Until: now.Add(59 * time.Minute), Minutes: 60, Kept: []Target{red}},
		{Target: red, Since: now.Add(-time.Minute), Shutdown: true, Kept: []Target{red}},
	}
	if got := m.Work(); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if got := strings.Join(r.calls, ","); got != "apply,apply,shutdown red fe80::1%eth1 ,apply" {
		t.Errorf("calls %s", got)
	}
	m = manager(file, r) // after a restart
	m.now = func() time.Time { return now }
	m.Load()
	if got := m.Work(); !reflect.DeepEqual(got, want) {
		t.Errorf("after a restart %+v", got)
	}

	st, err := m.Status(ctx)
	check(err)
	if len(st) != 2 || len(st[0].Sessions) != 3 || len(st[1].Sessions) != 1 {
		t.Fatalf("status %+v", st)
	}
	if s := st[0].Sessions[0]; s.Active != 7 || s.Advertised != 4 || s.Interface != "eth0" || s.Rates.RxBits != 7 {
		t.Errorf("session %+v", s)
	}
	if s := st[1].Sessions[0]; s.Interface != "eth1" || st[0].Sessions[2].Interface != "" {
		t.Errorf("interfaces %+v", st)
	}

	// Another text and end, the rest stays.
	check(m.Start(ctx, all, "new cable", 2*time.Hour))
	if w := m.Work()[0]; w.Text != "new cable" || !w.Until.Equal(now.Add(2*time.Hour)) || !w.Since.Equal(want[0].Since) {
		t.Errorf("changed to %+v", w)
	}
	m.expire(ctx)
	if len(m.Work()) != 2 {
		t.Error("ended too early")
	}
	now = now.Add(2 * time.Hour)
	r.err = errors.New("no answer")
	m.expire(ctx)
	if len(m.Work()) != 2 {
		t.Error("forgotten although the routing daemon does not know")
	}
	r.err = nil
	m.expire(ctx)
	if w := m.Work(); len(w) != 1 || w[0].Target != red {
		t.Errorf("after the end %+v", w)
	}
	check(m.Stop(ctx, red))
	if st, err := m.Status(ctx); err != nil || len(st) != 0 {
		t.Errorf("status %+v, %v", st, err)
	}
}

func TestRefusals(t *testing.T) {
	r, ctx := &router{}, t.Context()
	m := manager(filepath.Join(t.TempDir(), "maintenance.json"), r)
	for what, err := range map[string]error{
		"unknown neighbor": m.Start(ctx, Target{Neighbor: "203.0.113.1"}, "", 0), "quotation marks": m.Start(ctx, Target{}, `"; down`, 0),
		"line break": m.Start(ctx, Target{}, "a\nb", 0), "too long": m.Start(ctx, Target{}, strings.Repeat("a", 129), 0),
		"in the past": m.Start(ctx, Target{}, "", -1), "stop": m.Stop(ctx, Target{}), "shutdown": m.Shutdown(ctx, Target{}),
	} {
		if !errors.Is(err, ErrRequest) {
			t.Errorf("%s: %v", what, err)
		}
	}
	r.err = errors.New("no answer")
	if err := m.Start(ctx, Target{}, "", 0); err == nil || errors.Is(err, ErrRequest) || len(m.Work()) != 0 {
		t.Errorf("the routing daemon does not answer: %v, %+v", err, m.Work())
	}
}

// TestEnd: what is extended at the last moment goes on, and a wrong clock does not keep the router
// out of service for longer than it was to be.
func TestEnd(t *testing.T) {
	file := filepath.Join(t.TempDir(), "maintenance.json")
	r, ctx := &router{}, t.Context()
	m := manager(file, r)
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	if err := m.Start(ctx, Target{}, "", time.Hour); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	m.change.Lock() // somebody extends it
	done := make(chan struct{})
	go func() { defer close(done); m.expire(ctx) }()
	time.Sleep(50 * time.Millisecond)
	work := m.Work()
	work[0].Until = now.Add(time.Hour)
	if err := m.store(work); err != nil {
		t.Fatal(err)
	}
	m.change.Unlock()
	<-done
	if len(m.Work()) != 1 {
		t.Fatal("ended although it was extended")
	}

	now = time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC) // after a reboot, without a battery
	m = manager(file, r)
	m.now = func() time.Time { return now }
	m.Load()
	now = now.Add(59 * time.Minute)
	m.expire(ctx)
	if len(m.Work()) != 1 {
		t.Error("ended too early")
	}
	now = now.Add(time.Minute)
	m.expire(ctx)
	if len(m.Work()) != 0 {
		t.Error("waits for the clock")
	}
}

// TestCameUpLater: the routes of a neighbor that connected during maintenance are drained
// already, so more maintenance must not change that.
func TestCameUpLater(t *testing.T) {
	r, ctx := &router{}, t.Context()
	m := manager(filepath.Join(t.TempDir(), "maintenance.json"), r)
	m.work = []Work{{Target: Target{}}} // since before it came
	if err := m.Start(ctx, Target{"red", "fe80::1%eth1"}, "", 0); err != nil {
		t.Fatal(err)
	}
	if w := m.Work()[1]; len(w.Kept) != 0 {
		t.Errorf("%+v", w)
	}
}
