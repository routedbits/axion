package memguard

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type machine struct {
	*Guard
	t     *testing.T
	clock time.Time
	pid   int
	calls []string
}

func newMachine(t *testing.T) *machine {
	m := &machine{t: t, clock: time.Unix(1767000000, 0), pid: 100}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "pressure"), 0o700); err != nil {
		t.Fatal(err)
	}
	m.Guard = m.guard(dir)
	m.set(0, 0, 100000)
	return m
}

func (m *machine) guard(dir string) *Guard {
	g := &Guard{Proc: dir, File: filepath.Join(dir, "state"), Log: slog.New(slog.DiscardHandler), PID: func() int { return m.pid }}
	g.Apply = func(context.Context) error {
		m.calls = append(m.calls, fmt.Sprintf("apply held=%v", g.Held()))
		return nil
	}
	g.Reboot = func() error { m.calls = append(m.calls, "reboot"); return nil }
	g.now = func() time.Time { return m.clock }
	g.kill = func(pid int) error { m.calls = append(m.calls, fmt.Sprintf("kill %d", pid)); m.pid++; return nil }
	return g
}

func (m *machine) set(stalled float64, oomKills, uptime int) {
	m.t.Helper()
	for name, text := range map[string]string{
		"pressure/memory": fmt.Sprintf("some avg10=99.00 avg60=1.00 avg300=0.00 total=1\nfull avg10=%.2f avg60=0.00 avg300=0.00 total=1\n", stalled),
		"vmstat":          fmt.Sprintf("nr_free_pages 1\noom_kill %d\nunevictable 0\n", oomKills),
		"uptime":          fmt.Sprintf("%d.00 1.00\n", uptime),
	} {
		if err := os.WriteFile(filepath.Join(m.Proc, name), []byte(text), 0o600); err != nil {
			m.t.Fatal(err)
		}
	}
}

func (m *machine) pass(d time.Duration) {
	for end := m.clock.Add(d); m.clock.Before(end); m.clock = m.clock.Add(interval) {
		m.step(context.Background())
	}
}

func (m *machine) want(calls ...string) {
	m.t.Helper()
	if got := strings.Join(m.calls, ", "); got != strings.Join(calls, ", ") {
		m.t.Errorf("did %q, want %q", got, calls)
	}
	m.calls = nil
}

func TestStopsBGPAndTriesAgainLater(t *testing.T) {
	m := newMachine(t)
	m.pass(time.Minute)
	m.set(60, 0, 100000)
	m.pass(patience - 10*time.Second) // a table loads
	m.set(10, 0, 100000)
	m.pass(time.Minute)
	m.want()

	pause := DefaultRetry
	for range 6 {
		m.set(60, 0, 100000)
		m.pass(patience + 2*interval)
		m.want(fmt.Sprintf("kill %d", m.pid-1), "apply held=true")
		if s := m.Status(); s.HeldUntil.Sub(s.LastStop) != pause || s.Reason == "" {
			t.Errorf("status %+v, want a pause of %v", s, pause)
		}
		m.set(0, 0, 100000)
		m.pass(pause - time.Minute)
		m.want()
		m.pass(time.Minute)
		m.want("apply held=false")
		pause = min(2*pause, maxPause)
	}
	m.pass(maxPause + forget)
	if s := m.Status(); s.Stops != 0 {
		t.Errorf("not forgotten: %+v", s)
	}
}

// TestLogsUntil: the log says in UTC until when BGP is stopped, whatever the time zone.
func TestLogsUntil(t *testing.T) {
	m := newMachine(t)
	m.clock = m.clock.In(time.FixedZone("", 7200))
	var log strings.Builder
	m.Log = slog.New(slog.NewTextHandler(&log, nil))
	m.set(60, 0, 100000)
	m.pass(patience + 2*interval)
	if want := m.Status().HeldUntil.UTC().Format("until=\"2006-01-02 15:04:05 UTC\""); !strings.Contains(log.String(), want) {
		t.Errorf("no %s in:\n%s", want, log.String())
	}
}

// TestFastMachine gets into trouble within seconds.
func TestFastMachine(t *testing.T) {
	m := newMachine(t)
	m.set(75, 0, 100000)
	m.pass(severePatience - interval)
	m.set(50, 0, 100000) // a short peak
	m.pass(10 * time.Second)
	m.want()
	m.set(75, 0, 100000)
	m.pass(severePatience + 2*interval)
	m.want("kill 100", "apply held=true")
}

func TestMachineStoodStill(t *testing.T) {
	m := newMachine(t)
	m.pass(10 * time.Second)
	m.clock = m.clock.Add(time.Minute) // for another reason, such as a snapshot
	m.pass(10 * time.Second)
	m.want()
	m.set(50, 0, 100000)
	m.clock = m.clock.Add(30 * time.Second)
	m.pass(interval)
	m.want("kill 100", "apply held=true")
}

func TestKernelWasFaster(t *testing.T) {
	m := newMachine(t)
	m.pass(10 * time.Second)
	m.set(0, 1, 100000) // it ended another process
	m.pass(10 * time.Second)
	m.want()
	m.set(0, 2, 100000)
	m.pid++
	m.pass(10 * time.Second)
	m.want("kill 101", "apply held=true")
}

// TestLimitOfBIRD: the kernel ends BIRD, which init may have started again before
// anybody looks, or not yet.
func TestLimitOfBIRD(t *testing.T) {
	m := newMachine(t)
	m.Events = filepath.Join(m.Proc, "events")
	events := func(n int) {
		if err := os.WriteFile(m.Events, fmt.Appendf(nil, "low 0\nmax 9\noom 1\noom_kill %d\noom_group_kill 0\n", n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	events(3) // before this process started
	m.pass(10 * time.Second)
	m.want()
	events(4)
	m.pass(10 * time.Second)
	m.want("kill 100", "apply held=true")
}

func TestRebootsIfNothingElseHelps(t *testing.T) {
	m := newMachine(t)
	m.set(90, 0, 60)
	m.pass(10 * time.Minute)
	m.want("kill 100", "apply held=true") // too soon after the last boot
	m.set(90, 0, 1000)
	m.pass(interval)
	m.want("reboot")
}

func TestStateSurvivesTheProcess(t *testing.T) {
	m := newMachine(t)
	m.set(90, 0, 60)
	m.pass(patience + 2*interval)
	m.want("kill 100", "apply held=true")
	m.set(0, 0, 60)
	m.Guard = m.guard(m.Proc)
	m.Load()
	if !m.Held() {
		t.Fatal("forgotten")
	}
	// The user has made room and does not want to wait.
	if err := m.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	m.want("apply held=false")
	if err := m.Resume(context.Background()); err == nil {
		t.Error("nothing to resume")
	}
}

func TestDisabled(t *testing.T) {
	m := newMachine(t)
	m.set(90, 0, 100000)
	m.pass(patience + 2*interval)
	m.want("kill 100", "apply held=true")
	m.Configure(false, 0)
	m.pass(time.Hour)
	m.want("apply held=false")
	if m.Status().Inactive == "" {
		t.Error("looks active")
	}
	m.Configure(true, 0)
	if err := os.Remove(filepath.Join(m.Proc, "pressure", "memory")); err != nil {
		t.Fatal(err)
	}
	m.pass(interval)
	if m.Status().Inactive == "" {
		t.Error("looks active without a measurement")
	}
}
