package health

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestLimits(t *testing.T) {
	dir := t.TempDir()
	write := func(max string, current, file, ends int) {
		t.Helper()
		for name, text := range map[string]string{
			"memory.max": max + "\n", "memory.current": fmt.Sprintln(current), "memory.stat": fmt.Sprintf("anon 5\nfile %d\nfile_mapped 7\nshmem 0\n", file),
			"memory.events": fmt.Sprintf("low 0\noom 9\noom_kill %d\n", ends),
		} {
			if err := os.MkdirAll(filepath.Join(dir, Bird), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, Bird, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	var log strings.Builder
	m, s := &Monitor{Groups: dir, File: filepath.Join(dir, "ended")}, &state{}
	expect := func(what, want string) {
		t.Helper()
		log.Reset()
		m.limits(Bird, m.limit(Bird), s, slog.New(slog.NewTextHandler(&log, nil)))
		if got := log.String(); want == "" && got != "" || !strings.Contains(got, want) {
			t.Errorf("%s: want %q in the log, got %q", what, want, got)
		}
	}
	expect("no group", "")
	write("max", 99<<20, 0, 0)
	if l := m.limit(Bird); l != nil {
		t.Errorf("no limit: %+v", l)
	}
	write("104857600", 95<<20, 50<<20, 0) // files can be taken back
	if l := m.limit(Bird); l == nil || *l != (Limit{Max: 100 << 20, Used: 45 << 20}) {
		t.Errorf("limit: %+v", l)
	}
	expect("half", "")
	write("104857600", 90<<20, 0, 0)
	expect("nearly full", "nearly reached")
	expect("still", "")
	write("104857600", 65<<20, 0, 0)
	expect("a bit less", "")
	write("104857600", 90<<20, 0, 0)
	expect("the same again", "")
	write("104857600", 10<<20, 0, 2)
	expect("ended", "because of insufficient memory")
	s = &state{} // of the next process
	expect("known already", "")
	write("104857600", 90<<20, 0, 2)
	expect("nearly full again", "nearly reached")
}

// TestLeak: the daemon starts anew before it takes too much memory, but not in a loop,
// not for a moment's need and not in the middle of a commit. The next one tells.
func TestLeak(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "group", Axion), 0o755); err != nil {
		t.Fatal(err)
	}
	limit := func(bytes int) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "group", Axion, "memory.max"), []byte(strconv.Itoa(bytes)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	proc := func(uptime int) { // of this process, as the daemon
		t.Helper()
		self := filepath.Join(dir, "proc", strconv.Itoa(os.Getpid()))
		if err := os.MkdirAll(self, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, text := range map[string]string{
			filepath.Join(self, "status"):         "RssAnon:\t  50000 kB\nVmSwap:\t 30000 kB\n",
			filepath.Join(dir, "proc", "meminfo"): "MemTotal:  1000000 kB\n",
			filepath.Join(self, "stat"):           "1 (axion) S" + strings.Repeat(" 0", 30),
			filepath.Join(dir, "proc", "uptime"):  fmt.Sprintf("%d.0 0", uptime),
		} {
			if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	var log strings.Builder
	exits, busy := 0, false
	start := func() *Monitor {
		m := &Monitor{
			Proc: filepath.Join(dir, "proc"), Groups: filepath.Join(dir, "group"), File: filepath.Join(dir, "ended"),
			Log: slog.New(slog.NewTextHandler(&log, nil)), Exit: func() { exits++ }, Busy: func() bool { return busy },
			Checks: map[string]func(context.Context) error{Axion: func(context.Context) error { return nil }},
		}
		m.recall(m.Log)
		return m
	}
	m := start()
	expect := func(what string, want int) {
		t.Helper()
		exits = 0
		for range 3 {
			m.check(t.Context(), Axion)
		}
		if exits != want {
			t.Errorf("%s: %d restarts, want %d", what, exits, want)
		}
	}
	const mib = 1 << 20
	limit(100 * mib)
	proc(60)
	expect("just started", 0)
	proc(130)
	limit(200 * mib)
	expect("enough left", 0)
	limit(0) // none, as on small machines
	expect("less than a quarter of the memory", 0)
	if most := m.most(nil); most != 250000<<10 {
		t.Errorf("without a limit: %d", most)
	}
	m.Wanted = func() int64 { return 5 << 20 }
	if most := m.most(nil); most != 250000<<10+5<<20 {
		t.Errorf("with a large log: %d", most)
	}
	m.Wanted = nil
	limit(100 * mib)
	busy = true
	expect("during a commit", 0)
	busy = false
	m.over = false
	if m.check(t.Context(), Axion); exits != 0 {
		t.Error("the first check decided")
	}
	if m.check(t.Context(), Axion); exits != 1 {
		t.Error("a leak was ignored")
	}

	log.Reset()
	m = start()
	if !strings.Contains(log.String(), "needed too much memory") {
		t.Errorf("the next daemon does not tell why: %s", log.String())
	}
	expect("pauses grow", 0)
	proc(250)
	expect("still leaks", 2) // the test goes on after the first
	log.Reset()
	start()
	m = start()
	if strings.Count(log.String(), "needed too much memory") != 1 {
		t.Errorf("not told once: %s", log.String())
	}
	if l, err := m.Services(); err != nil || !strings.Contains(l[1].LastError, "started again (2 in total") {
		t.Errorf("status: %+v, %v", l, err)
	}
}
