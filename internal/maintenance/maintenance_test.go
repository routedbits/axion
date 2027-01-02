package maintenance

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/vrrp"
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

func (r *router) Shutdown(ctx context.Context, which func(*bird.Session) bool, text string) error {
	r.calls = append(r.calls, strings.TrimSpace("shutdown "+text))
	l, _ := r.Sessions(ctx)
	for _, s := range l {
		if which(s) {
			r.calls = append(r.calls, strings.TrimSpace(s.Instance+" "+s.Neighbor))
		}
	}
	return nil
}

func manager(file string, r *router) *Manager {
	m := &Manager{File: file, Log: slog.New(slog.DiscardHandler), Routing: r,
		Links: func() ([]netif.Link, error) {
			return []netif.Link{{Name: "eth0", Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.9/24")}, Rates: &netif.Rates{RxBits: 7}},
				{Name: "eth1", Instance: "red", Rates: &netif.Rates{TxBits: 9}},
				{Name: "gre1", Dynamic: []netip.Prefix{netip.MustParsePrefix("198.51.100.2/24")}}}, nil
		},
		Find: func(t Target) (Target, error) {
			if t.Neighbor == "203.0.113.1" {
				return t, errors.New("no such neighbor")
			}
			return t, nil
		}}
	m.Scope = func(w Work) Scope { // of eth1, which has a tunnel on it
		return Scope{Interfaces: []string{w.Interface, "gre1"}, Neighbors: []Target{{Instance: "red", Neighbor: "fe80::1%eth1"}, {Neighbor: "198.51.100.1"}}}
	}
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
	all, red := Target{}, Target{Instance: "red", Neighbor: "fe80::1%eth1"}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(m.Start(ctx, all, "new fans", time.Hour))
	check(m.Start(ctx, red, "", 0))
	now = now.Add(time.Minute)
	check(m.CloseSessions(ctx, red))
	want := []Work{
		{Target: all, Text: "new fans", Since: now.Add(-time.Minute), Until: now.Add(59 * time.Minute), Minutes: 60, Kept: []Target{red}},
		{Target: red, Since: now.Add(-time.Minute), CloseSessions: true, Kept: []Target{red}},
	}
	if got := m.Work(); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if got := strings.Join(r.calls, ","); got != "apply,apply,shutdown,red fe80::1%eth1,apply" {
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
		"in the past": m.Start(ctx, Target{}, "", -1), "stop": m.Stop(ctx, Target{}), "close_sessions": m.CloseSessions(ctx, Target{}),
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
	if err := m.Start(ctx, Target{Instance: "red", Neighbor: "fe80::1%eth1"}, "", 0); err != nil {
		t.Fatal(err)
	}
	if w := m.Work()[1]; len(w.Kept) != 0 {
		t.Errorf("%+v", w)
	}
}

// TestInterface: everything that runs over it is in maintenance, and nothing else.
func TestInterface(t *testing.T) {
	file := filepath.Join(t.TempDir(), "maintenance.json")
	r, ctx := &router{}, t.Context()
	m := manager(file, r)
	m.Groups = func() []vrrp.Status { return []vrrp.Status{{Interface: "eth0"}, {Interface: "eth1"}} }
	eth1, red := Target{Interface: "eth1"}, Target{Instance: "red", Neighbor: "fe80::1%eth1"}
	for _, err := range []error{m.Start(ctx, eth1, "", 0), m.Start(ctx, red, "", 0), m.CloseSessions(ctx, eth1)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(r.calls, ","); got != "apply,apply,shutdown,red fe80::1%eth1,198.51.100.1,apply" {
		t.Errorf("calls %s", got)
	}
	m = manager(file, r) // after a restart
	m.Groups = func() []vrrp.Status { return []vrrp.Status{{Interface: "eth0"}, {Interface: "eth1"}} }
	m.Load()
	w := m.Work()[0]
	if w.Target != eth1 || !w.CloseSessions || !reflect.DeepEqual(w.Kept, []Target{red}) ||
		!reflect.DeepEqual(w.Learned, []Network{{"gre1", netip.MustParsePrefix("198.51.100.2/24")}}) {
		t.Errorf("%+v", w)
	}
	m.SetDrained(Scope{Interfaces: []string{"eth1", "gre1", "eth1"}, Neighbors: []Target{red, {Neighbor: "198.51.100.1"}}})
	if got, want := m.Drained(), (Scope{Interfaces: []string{"eth1", "gre1"}, Neighbors: []Target{red, {Neighbor: "198.51.100.1"}}}); !reflect.DeepEqual(got, want) {
		t.Errorf("drained %+v, want %+v", got, want)
	}
	st, err := m.Status(ctx)
	if err != nil || len(st[0].Sessions) != 2 || len(st[0].Groups) != 1 || st[0].Groups[0].Interface != "eth1" || st[0].Rates == nil || st[0].Rates.TxBits != 9 {
		t.Errorf("%+v, %v", st, err)
	}
	if err := m.Stop(ctx, eth1); err != nil || len(m.Work()) != 1 {
		t.Errorf("%v, %+v", err, m.Work())
	}
}

// TestUnknownWork: what a newer version has stored must not take the whole router out of service.
func TestUnknownWork(t *testing.T) {
	file := filepath.Join(t.TempDir(), "maintenance.json")
	if err := os.WriteFile(file, []byte(`[{"rack":"a7","since":"2027-01-01T12:00:00Z","close_sessions":true},
{"interface":"eth1","since":"2027-01-01T12:00:00Z","close_sessions":false},{"neighbor":7}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	m := manager(file, &router{})
	m.Load()
	if w := m.Work(); len(w) != 1 || w[0].Target != (Target{Interface: "eth1"}) {
		t.Errorf("%+v", w)
	}
}

// TestLearnedNetworks: a lease that is gone for a moment is remembered, and another start takes
// notice of new ones, with the neighbors in them.
func TestLearnedNetworks(t *testing.T) {
	r, ctx := &router{}, t.Context()
	m := manager(filepath.Join(t.TempDir(), "maintenance.json"), r)
	lease := func(name, prefix string) netif.Link {
		return netif.Link{Name: name, Dynamic: []netip.Prefix{netip.MustParsePrefix(prefix)}}
	}
	red := Target{Instance: "red", Neighbor: "fe80::1%eth1"}
	m.Scope = func(w Work) (s Scope) {
		if len(w.Learned) > 2 {
			s.Neighbors = []Target{red}
		}
		return s
	}
	for _, x := range []struct {
		links []netif.Link
		want  string
		kept  int
	}{
		{[]netif.Link{lease("eth0", "192.0.2.5/24"), lease("eth1", "10.0.0.5/24")}, "eth0 192.0.2.5/24 eth1 10.0.0.5/24", 0},
		{[]netif.Link{{Name: "eth0"}, lease("eth1", "10.0.1.5/24")}, "eth0 192.0.2.5/24 eth1 10.0.1.5/24", 0},
		{[]netif.Link{lease("eth2", "10.0.2.5/24")}, "eth0 192.0.2.5/24 eth1 10.0.1.5/24 eth2 10.0.2.5/24", 1},
		{nil, "eth0 192.0.2.5/24 eth1 10.0.1.5/24 eth2 10.0.2.5/24", 1},
	} {
		m.Links = func() ([]netif.Link, error) { return x.links, nil }
		if err := m.Start(ctx, Target{Interface: "eth0"}, "", 0); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, n := range m.Work()[0].Learned {
			got = append(got, n.Interface+" "+n.Prefix.String())
		}
		if s := strings.Join(got, " "); s != x.want || len(m.Work()[0].Kept) != x.kept {
			t.Errorf("%s, want %s; %+v", s, x.want, m.Work()[0].Kept)
		}
	}
}
