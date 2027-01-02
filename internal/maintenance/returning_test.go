package maintenance

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/routedbits/axion/internal/bird"
)

// peer sends its routes again when it is asked to: first those that policies reject.
type peer struct {
	rejected, accepted time.Duration // how long each of them take, or never
	internal           bool
	imported           uint64 // during maintenance
}

type neighbors struct {
	router
	peers map[string]peer
	asked time.Time
	hangs bool // BIRD does not answer any more
}

func (r *neighbors) Sessions(context.Context) (out []*bird.Session, _ error) {
	if r.hangs && !r.asked.IsZero() {
		return nil, errors.New("no answer")
	}
	// share is how many of 1000 have come.
	share := func(begin, takes time.Duration) uint64 {
		if since := time.Since(r.asked) - begin; !r.asked.IsZero() && takes > 0 && since > 0 {
			return uint64(1000 * min(since, takes) / takes)
		}
		return 0
	}
	for name, p := range r.peers {
		bad, good := share(0, p.rejected), share(p.rejected, p.accepted)
		s := &bird.Session{Neighbor: name, State: "Established", PeerAS: 1, LocalAS: 2, Capabilities: []*bird.Capability{{Name: "Route refresh"}},
			Families: []*bird.Family{{Name: "inet", Imported: p.imported, Changes: []*bird.Changes{{Name: "import updates", Received: 150 + bad + good, Filtered: 50 + bad}}}}}
		if p.internal {
			s.LocalAS = 1
		}
		out = append(out, s)
	}
	return out, nil
}

// TestReturn: others only learn of the router once it has its own routes again, but a neighbor that
// does not send them cannot keep it out of service.
func TestReturn(t *testing.T) {
	const a, b = "192.0.2.1", "192.0.2.2"
	fast, silent := peer{accepted: time.Second, imported: 1000}, peer{imported: 1000}
	for what, tt := range map[string]struct {
		peers    map[string]peer
		own      string // has its own policy for maintenance
		also     string // is in maintenance by itself
		closed   bool
		hangs    bool
		min, max time.Duration // how long it waits, or not at all
		warns    string
	}{
		"all send":              {peers: map[string]peer{a: fast, b: {accepted: 20 * time.Second, imported: 1000}}, min: 20 * time.Second, max: 23 * time.Second},
		"most are rejected":     {peers: map[string]peer{a: {rejected: 4 * silence, accepted: time.Second, imported: 1000}}, min: 4*silence + time.Second, max: 4*silence + 4*time.Second},
		"one does not":          {peers: map[string]peer{a: fast, b: silent}, min: silence, max: silence + 3*time.Second, warns: b},
		"it takes far too long": {peers: map[string]peer{b: {accepted: time.Hour, imported: 1000}}, min: longest, max: longest, warns: b},
		"own policy rejects":    {peers: map[string]peer{a: {accepted: 20 * time.Second}}, own: a, min: 20*time.Second + silence, max: 23*time.Second + silence},
		"internal, own policy":  {peers: map[string]peer{a: {accepted: 20 * time.Second, imported: 10, internal: true}}, own: a, min: 20*time.Second + silence, max: 23*time.Second + silence},
		"internal":              {peers: map[string]peer{a: {imported: 1000, internal: true}}},
		"stays in maintenance":  {peers: map[string]peer{a: silent}, also: a},
		"BIRD does not answer":  {peers: map[string]peer{a: fast}, hangs: true, min: silence, max: silence + 2*time.Second, warns: "no answer"},
		"sessions are closed":   {peers: map[string]peer{a: fast}, closed: true},
	} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := &neighbors{peers: tt.peers, hangs: tt.hangs}
				m := manager(filepath.Join(t.TempDir(), "maintenance.json"), &r.router)
				var log bytes.Buffer
				m.Routing, m.Log = r, slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn}))
				m.Own = func() []Target {
					if tt.own == "" {
						return nil
					}
					return []Target{{Neighbor: tt.own}}
				}
				check := func(err error) {
					t.Helper()
					if err != nil {
						t.Fatal(err)
					}
				}
				check(m.Start(t.Context(), Target{}, "", 0))
				if tt.also != "" {
					check(m.Start(t.Context(), Target{Neighbor: tt.also}, "", 0))
				}
				if tt.closed {
					check(m.CloseSessions(t.Context(), Target{}))
				}
				var ending []bool
				m.Apply = func(context.Context) error {
					now := slices.ContainsFunc(m.Work(), func(w Work) bool { return w.Ending })
					if now {
						r.asked = time.Now()
						again := manager(m.File, &r.router) // after a crash
						if again.Load(); len(again.Work()) != 0 {
							t.Errorf("stored %+v", again.Work())
						}
					}
					ending = append(ending, now)
					return nil
				}
				start := time.Now()
				check(m.Stop(t.Context(), Target{}))
				if took := time.Since(start); took < tt.min || took > tt.max {
					t.Errorf("took %s", took)
				}
				want := []bool{true, false}
				if tt.max == 0 {
					want = []bool{false}
				}
				if !slices.Equal(ending, want) || index(m.Work(), Target{}) >= 0 {
					t.Errorf("applied %v, left %+v", ending, m.Work())
				}
				if got := log.String(); (got != "") != (tt.warns != "") || !strings.Contains(got, tt.warns) {
					t.Errorf("warns %q", got)
				}
			})
		})
	}
}
