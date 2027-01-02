package health

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/supervise"
)

type rig struct {
	*Monitor
	file      string
	birdFails atomic.Bool
	selfFails atomic.Bool
	exits     atomic.Int32
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{file: filepath.Join(t.TempDir(), "pid")}
	fails := func(b *atomic.Bool) func(context.Context) error {
		return func(context.Context) error {
			if b.Load() {
				return errors.New("no answer")
			}
			return nil
		}
	}
	r.Monitor = &Monitor{
		Proc: "/proc", PIDFile: r.file, Log: slog.New(slog.DiscardHandler), Exit: func() { r.exits.Add(1) },
		Checks:   map[string]func(context.Context) error{Bird: fails(&r.birdFails), Axion: fails(&r.selfFails)},
		interval: 5 * time.Millisecond, killAfter: 100 * time.Millisecond,
	}
	return r
}

// process starts a program that stands in for BIRD.
func (r *rig) process(t *testing.T, script string) <-chan error {
	t.Helper()
	cmd := exec.Command("sh", "-c", script)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.file, []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	return ended
}

func wait(t *testing.T, what string, f func() bool) {
	t.Helper()
	for range 3000 {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

func (r *rig) run(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	bird := supervise.Result("bird", func() error { r.RunBird(ctx); return nil })
	go func() { r.Run(ctx); <-bird; close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

func (r *rig) bird() Service {
	l, _ := r.Services()
	return l[0]
}

func TestHungServiceIsEnded(t *testing.T) {
	r := newRig(t)
	ended := r.process(t, "sleep 60")
	r.run(t)
	wait(t, "healthy", func() bool { return r.bird().Healthy })
	if s := r.bird(); s.PID == 0 || s.Memory == 0 || s.Uptime < 0 || s.Uptime > 5 {
		t.Errorf("service %+v", s)
	}
	r.birdFails.Store(true)
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("it still runs")
	}
	if s := r.bird(); s.Healthy || s.Problem != "no answer" || s.PID != 0 {
		t.Errorf("service %+v", s)
	}
	r.birdFails.Store(false)
	r.process(t, "sleep 60") // what init does
	wait(t, "restart is counted", func() bool { s := r.bird(); return s.Healthy && s.Restarts == 1 })
	if r.exits.Load() != 0 {
		t.Error("the daemon itself was fine")
	}
}

func TestBusyServiceIsLeftAlone(t *testing.T) {
	r := newRig(t)
	ended := r.process(t, "while :; do :; done")
	wait(t, "the kernel counts its work", func() bool { return r.bird().CPU > 0 })

	// How much it gets done between two checks depends on what else the machine does, so
	// from here on the test says what the kernel has counted.
	pid := strconv.Itoa(r.PID(Bird))
	stat, err := os.ReadFile(filepath.Join("/proc", pid, "stat"))
	if err != nil {
		t.Fatal(err)
	}
	name, rest, _ := strings.Cut(string(stat), ") ")
	fields := strings.Fields(rest)
	r.Proc = t.TempDir()
	if err := os.Mkdir(filepath.Join(r.Proc, pid), 0o700); err != nil {
		t.Fatal(err)
	}
	var checks atomic.Int32
	r.Checks[Bird] = func(context.Context) error {
		fields[11] = strconv.Itoa(int(checks.Add(1)) * 100 * ticksPerSec) // utime
		if err := os.WriteFile(filepath.Join(r.Proc, pid, "stat"), []byte(name+") "+strings.Join(fields, " ")), 0o600); err != nil {
			t.Error(err)
		}
		return errors.New("no answer")
	}
	if err := os.WriteFile(filepath.Join(r.Proc, "uptime"), []byte("1000000.00 0.00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.run(t)
	wait(t, "checks", func() bool { return checks.Load() > 3*maxFailures })
	select {
	case <-ended:
		t.Error("it was ended although it is working")
	default:
	}
}

// TestWaitingServiceIsLeftAlone: one that hardly gets a processor works as well, as long as
// it wants one. If that goes on and on, it is in an endless loop.
func TestWaitingServiceIsLeftAlone(t *testing.T) {
	r := newRig(t)
	ended := r.process(t, "sleep 60")
	pid := strconv.Itoa(r.PID(Bird))
	r.Proc = t.TempDir()
	// Threads work while the first one waits for them.
	for thread, state := range map[string]string{pid: "S", "1": "R"} {
		dir := filepath.Join(r.Proc, pid, "task", thread)
		if err := errors.Join(os.MkdirAll(dir, 0o700), os.WriteFile(filepath.Join(dir, "stat"), []byte(thread+" (a) b) "+state+" 1 1"), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	var checks atomic.Int32
	r.Checks[Bird] = func(context.Context) error {
		select {
		case <-ended:
			return nil
		default:
			checks.Add(1)
			return errors.New("no answer")
		}
	}
	r.run(t)
	wait(t, "it is ended", func() bool { return r.PID(Bird) == 0 })
	if n := checks.Load(); n < maxBusy {
		t.Errorf("it was ended after %d checks although it is working", n)
	}
}

func TestUnresponsiveDaemonExits(t *testing.T) {
	r := newRig(t)
	r.selfFails.Store(true)
	r.run(t)
	wait(t, "exit", func() bool { return r.exits.Load() > 0 })
}

func TestRestart(t *testing.T) {
	r := newRig(t)
	if err := r.Restart(Bird); err == nil {
		t.Error("BIRD does not run")
	}
	// A process that ignores the request is killed.
	ended := r.process(t, "trap '' TERM; while :; do sleep 0.05; done")
	time.Sleep(50 * time.Millisecond)
	if err := r.Restart(Bird); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("it still runs")
	}
	if err := r.Restart("sshd"); !errors.Is(err, ErrUnknown) {
		t.Errorf("err = %v", err)
	}
	if err := r.Restart(Axion); err != nil {
		t.Error(err)
	}
	wait(t, "exit", func() bool { return r.exits.Load() == 1 })
}

func TestWatchdog(t *testing.T) {
	r := newRig(t)
	r.Watchdog = filepath.Join(t.TempDir(), "watchdog")
	if err := os.WriteFile(r.Watchdog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	bird := supervise.Result("bird", func() error { r.RunBird(ctx); return nil })
	go func() { r.Run(ctx); <-bird; close(done) }()
	content := func() string { b, _ := os.ReadFile(r.Watchdog); return string(b) }
	wait(t, "food", func() bool { return len(content()) > 3 })
	cancel()
	<-done
	if !strings.HasSuffix(content(), "V") {
		t.Error("the watchdog must be stopped at an orderly end")
	}
}

// TestWatchdogDoesNotWaitForBIRD: a slow answer must not restart the machine.
func TestWatchdogDoesNotWaitForBIRD(t *testing.T) {
	r := newRig(t)
	r.Watchdog = filepath.Join(t.TempDir(), "watchdog")
	if err := os.WriteFile(r.Watchdog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	asked := make(chan struct{}, 1)
	r.Checks[Bird] = func(context.Context) error { asked <- struct{}{}; <-t.Context().Done(); return nil }
	go r.RunBird(t.Context())
	go r.Run(t.Context())
	<-asked
	before, _ := os.ReadFile(r.Watchdog)
	wait(t, "food", func() bool { b, _ := os.ReadFile(r.Watchdog); return len(b) > len(before)+3 })
}

func TestRecordCrashes(t *testing.T) {
	file := filepath.Join(t.TempDir(), "crash")
	if err := os.WriteFile(file, []byte("panic: oops"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	RecordCrashes(file, slog.New(slog.NewTextHandler(&out, nil)))
	if b, err := os.ReadFile(file); !strings.Contains(out.String(), "panic: oops") || err != nil || len(b) > 0 {
		t.Errorf("log %q, file %q, %v", out.String(), b, err)
	}
}
