package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/netif"
)

// box is a machine with two sessions.
type box struct {
	t      *testing.T
	m      *Manager
	dir    string
	now    time.Time
	rate   float64  // sent
	got    float64  // received
	blind  bool     // no rates are known yet
	routes []uint64 // of each session, if it is up
	tried  bool     // the software is new, and may still be given up
	hangs  bool     // BIRD and the kernel do not answer
	calls  []string
	reboot error
}

func (b *box) Sessions(context.Context) (out []*bird.Session, err error) {
	if b.hangs {
		return nil, errors.New("no answer")
	}
	for n, instance := range []string{"", "red"} {
		s := &bird.Session{Neighbor: "2001:db8::1", Instance: instance, State: "Down"}
		if n < len(b.routes) {
			s.State, s.Families = "Established", []*bird.Family{{Imported: b.routes[n] / 2}, {Imported: b.routes[n] - b.routes[n]/2}}
		}
		out = append(out, s)
	}
	return out, nil
}

func (b *box) Shutdown(_ context.Context, _ func(*bird.Session) bool, text string) error {
	b.calls = append(b.calls, "shutdown "+text)
	return nil
}

// file writes one of /proc.
func (b *box) file(name, text string) {
	b.t.Helper()
	name = filepath.Join(b.dir, name)
	if err := errors.Join(os.MkdirAll(filepath.Dir(name), 0o700), os.WriteFile(name, []byte(text), 0o600)); err != nil {
		b.t.Fatal(err)
	}
}

// disk makes the one for the configuration work or not.
func (b *box) disk(works bool) {
	b.m.File = filepath.Join(b.dir, "none", "maintenance.json")
	if works {
		b.m.File = filepath.Join(b.dir, "maintenance.json")
	}
}

// boot starts the daemon, in a new run of the machine if it is given.
func (b *box) boot(id string) {
	b.t.Helper()
	if id != "" {
		b.file("sys/kernel/random/boot_id", id+"\n")
	}
	b.m = &Manager{
		File: filepath.Join(b.dir, "maintenance.json"), Proc: b.dir, Log: slog.New(slog.DiscardHandler), Routing: b,
		Links: func() ([]netif.Link, error) {
			if b.hangs {
				return nil, errors.New("no answer")
			}
			if b.blind {
				return []netif.Link{{Name: "eth0"}}, nil
			}
			return []netif.Link{{Name: "eth0", Rates: &netif.Rates{RxBits: b.got}}, {Name: "eth1", Rates: &netif.Rates{TxBits: b.rate}}, {Name: "eth2"}}, nil
		},
		Find:    func(t Target) (Target, error) { return t, nil },
		Apply:   func(context.Context) error { b.calls = append(b.calls, "apply"); return nil },
		Reboot:  func() error { b.calls = append(b.calls, "reboot"); return b.reboot },
		OnTrial: func() bool { return b.tried },
		now:     func() time.Time { return b.now },
	}
	b.m.Load()
}

// pass lets time pass, and returns what happened.
func (b *box) pass(d time.Duration) string {
	b.calls = nil
	for end := b.now.Add(d); b.now.Before(end); {
		b.now = b.now.Add(interval)
		b.m.expire(b.t.Context())
	}
	return strings.Join(b.calls, ",")
}

func (b *box) want(what, got, want string) {
	b.t.Helper()
	if got != want {
		b.t.Errorf("%s: did %q, want %q", what, got, want)
	}
}

// state is what is in maintenance.
func (b *box) state() string {
	w := b.m.Work()
	switch {
	case len(w) == 0:
		return "in service"
	case w[0].CloseSessions || w[0].Until.IsZero():
		return "without end"
	case w[0].Restart.Returning:
		return "returning, " + w[0].Restart.Outcome
	}
	return "draining"
}

func start(t *testing.T) *box {
	t.Helper()
	b := &box{t: t, dir: t.TempDir(), now: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC), rate: 5e6, routes: []uint64{1000, 10}}
	b.file("1/stat", "1 (a) b) S 0 1 1 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 77 1000\n")
	b.boot("one")
	if err := b.m.Restart(t.Context(), "fans", 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRestart(t *testing.T) {
	b := start(t)
	b.want("there is traffic", b.pass(3*time.Minute), "")
	b.rate = 1000
	b.want("quiet for a moment", b.pass(20*time.Second), "")
	b.got = 5e6
	b.want("it receives", b.pass(time.Minute), "")
	b.got, b.blind = 0, true
	b.want("nothing is known", b.pass(time.Minute), "")
	b.blind = false
	b.rate = 5e6
	b.want("traffic again", b.pass(time.Minute), "")
	b.rate = 1000
	b.boot("") // the daemon alone has crashed
	b.want("quiet", b.pass(35*time.Second), "shutdown fans,reboot")
	b.want("state", b.state(), "returning, drained")

	b.now = b.now.Add(time.Hour) // a slow machine
	b.routes = nil
	b.boot("two")
	b.want("no session yet", b.pass(3*time.Minute), "")
	b.routes = []uint64{850, 10}
	b.want("not all routes", b.pass(3*time.Minute), "")
	st, err := b.m.Status(t.Context())
	if err != nil || len(st) != 1 || st[0].Progress == nil || *st[0].Progress != (Progress{"eth1", 1000, 2, 860}) {
		t.Errorf("status %+v, %v", st, err)
	}
	b.routes = []uint64{950, 10}
	b.want("for a moment", b.pass(20*time.Second), "")
	b.want("all routes", b.pass(15*time.Second), "apply")
	b.want("state", b.state(), "in service")
}

// TestRestartEnds: nothing keeps the router from restarting, or out of service, for longer than
// it was to be.
func TestRestartEnds(t *testing.T) {
	b := start(t)
	b.hangs = true
	b.want("draining", b.pass(9*time.Minute), "")
	b.want("the time is over", b.pass(time.Minute), "shutdown fans,reboot")
	b.want("state", b.state(), "returning, timed-out")
	if err := b.m.Stop(t.Context(), Target{}); !errors.Is(err, ErrRequest) {
		t.Errorf("cancelled although the machine goes down: %v", err)
	}
	b.want("the machine does not go down", b.pass(115*time.Second), "")
	b.want("still", b.pass(5*time.Second), "apply")
	b.want("state", b.state(), "in service")

	b = start(t)
	b.hangs = true
	b.pass(10 * time.Minute)
	b.boot("two")
	b.want("returning", b.pass(5*time.Minute), "")
	b.boot("") // a crash does not begin the time again
	b.want("the time is over again", b.pass(5*time.Minute), "apply")
	b.want("state", b.state(), "in service")

	b = start(t)
	b.reboot = errors.New("no such process")
	b.want("the restart fails", b.pass(10*time.Minute), "shutdown fans,reboot,apply")
	b.want("state", b.state(), "in service")

	b = start(t)
	b.file("1/stat", "1 (a) b) S 0 1 1 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 78 1000\n")
	b.boot("") // a container has started again, on the same host
	b.want("state", b.state(), "returning, interrupted")

	b = start(t)
	b.boot("two") // the power has failed
	b.want("state", b.state(), "returning, interrupted")
	b.want("the routes are there", b.pass(35*time.Second), "apply")
	b.want("state", b.state(), "in service")
}

func TestRestartIsCancelled(t *testing.T) {
	b := start(t)
	ctx := t.Context()
	for what, err := range map[string]error{
		"again": b.m.Restart(ctx, "", time.Minute), "start": b.m.Start(ctx, Target{}, "", 0), "close-sessions": b.m.CloseSessions(ctx, Target{}),
	} {
		if !errors.Is(err, ErrRequest) {
			t.Errorf("%s: %v", what, err)
		}
	}
	old := b.m.Work()[0]
	if err := b.m.Stop(ctx, Target{}); err != nil {
		t.Fatal(err)
	}
	b.want("cancelled", b.pass(20*time.Minute), "")
	b.want("state", b.state(), "in service")

	if err := b.m.Restart(ctx, `"`, time.Hour); !errors.Is(err, ErrRequest) || b.state() != "in service" {
		t.Errorf("text: %v", err)
	}

	// The last step of the old one comes late, when there is another one already.
	if err := b.m.Restart(ctx, "", time.Hour); err != nil {
		t.Fatal(err)
	}
	b.calls = nil
	b.m.advance(ctx, old)
	b.want("another restart", strings.Join(b.calls, ","), "")
	b.want("state", b.state(), "draining")
}

// TestBrokenDisk: what cannot be stored does not keep the router out of service.
func TestBrokenDisk(t *testing.T) {
	b := start(t)
	b.disk(false)
	b.rate = 0
	b.want("cannot restart", b.pass(595*time.Second), "")
	b.want("the time is over", b.pass(5*time.Second), "apply")
	b.want("state", b.state(), "in service")
	b.disk(true)
	b.pass(interval)
	b.boot("")
	b.want("stored once it was possible", b.state(), "in service")

	b = start(t)
	b.boot("two")
	b.disk(false)
	b.want("the routes are there", b.pass(35*time.Second), "apply")
	b.want("state", b.state(), "in service")

	for what, end := range map[string]func() error{
		"stop": func() error { return b.m.Stop(t.Context(), Target{}) },
		"time": func() error { b.pass(time.Hour); return nil },
	} {
		b.disk(true)
		if err := b.m.Start(t.Context(), Target{}, "", time.Hour); err != nil {
			t.Fatal(err)
		}
		b.disk(false)
		if err := end(); err != nil || b.state() != "in service" {
			t.Errorf("%s: %v, %s", what, err, b.state())
		}
	}
}

// TestNewSoftware: the router does not return to service while the next restart may come at any
// time, as that would be one with traffic.
func TestNewSoftware(t *testing.T) {
	b := start(t)
	b.rate = 0
	b.pass(35 * time.Second)
	b.tried = true
	b.boot("new")
	b.want("the routes are there, but not all of the configuration", b.pass(2*time.Minute), "")
	b.tried = false
	b.boot("old") // it has returned to the version from before
	b.want("the version from before", b.pass(35*time.Second), "apply")
	b.want("state", b.state(), "in service")

	b = start(t)
	b.rate = 0
	b.pass(35 * time.Second)
	b.tried = true
	b.boot("new")
	b.pass(time.Minute)
	b.tried = false
	b.want("it works", b.pass(interval), "apply") // the routes are there for long enough

	b = start(t)
	b.rate = 0
	b.pass(35 * time.Second)
	b.tried = true
	b.boot("new")
	b.want("nobody decides", b.pass(20*time.Minute), "apply")
	b.want("state", b.state(), "in service")
}

// TestOlderSoftware: a version that knows nothing of restarts ends the maintenance as well.
func TestOlderSoftware(t *testing.T) {
	b := start(t)
	b.rate = 0
	b.pass(35 * time.Second)
	text, err := os.ReadFile(b.m.File)
	if err != nil {
		t.Fatal(err)
	}
	var work []map[string]any
	if err := json.Unmarshal(text, &work); err != nil || len(work) != 1 || work[0]["restart"] == nil {
		t.Fatalf("%v: %s", err, text)
	}
	delete(work[0], "restart")
	if text, err = json.Marshal(work); err != nil {
		t.Fatal(err)
	}
	b.file("maintenance.json", string(text))
	b.now = time.Unix(0, 0) // and the clock is wrong
	b.boot("older")
	if w := b.m.Work(); len(w) != 1 || w[0].CloseSessions {
		t.Errorf("sessions are not up: %+v", w)
	}
	b.want("the time is over", b.pass(10*time.Minute), "apply")
	if w := b.m.Work(); len(w) != 0 {
		t.Errorf("out of service: %+v", w)
	}
}
