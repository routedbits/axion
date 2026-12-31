package cpu

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func write(t *testing.T, dir, name, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func near(got, want float64) bool { return math.Abs(got-want) < 0.5 }

// TestAverages: processor 1 is full of packets while the other one idles.
func TestAverages(t *testing.T) {
	dir := t.TempDir()
	m := &Meter{Proc: dir}
	write(t, dir, "loadavg", "0.75 0.50 0.25 1/100 5\n")
	now, idle, idle1, packets := time.Unix(1000, 0), 1000, 1000, 1000
	step := func(busy bool) {
		write(t, dir, "stat", fmt.Sprintf("cpu  0 0 0 %d 0 0 %d 0 0 0\ncpu0 0 0 0 %d 0 0 0 0 0 0\ncpu1 0 0 0 %d 0 0 %d 0 0 0\nintr 5\n", idle+idle1, packets, idle, idle1, packets))
		m.measure(now)
		now = now.Add(interval)
		idle += 500
		if busy {
			packets += 500
		} else {
			idle1 += 500
		}
	}
	step(true)
	if u := m.Usage(); u.All.Now != (Split{}) || len(u.Processors) != 2 {
		t.Errorf("before there is anything to compare: %+v", u)
	}
	for range 24 { // two minutes
		step(true)
	}
	u := m.Usage()
	if u.Load != [3]float64{0.75, 0.5, 0.25} || !near(u.All.Now.Packets, 50) || !near(u.All.Now.Busy(), 50) {
		t.Errorf("all: %+v", u)
	}
	if a, b := u.Processors[0], u.Processors[1]; !near(a.Minute.Idle, 100) || !near(b.Now.Packets, 100) || !near(b.FifteenMinutes.Packets, 100) || b.Name != "1" {
		t.Errorf("processors: %+v", u.Processors)
	}
	for range 12 { // a minute without packets
		step(false)
	}
	b := m.Usage().Processors[1]
	if b.Now.Packets != 0 || b.Minute.Packets < 30 || b.Minute.Packets > 50 || b.FifteenMinutes.Packets < 60 {
		t.Errorf("a minute later: %+v", b)
	}
}

// TestCorrections: the kernel takes some of the time back, and a processor that was
// turned off returns.
func TestCorrections(t *testing.T) {
	dir := t.TempDir()
	m := &Meter{Proc: dir}
	now := time.Unix(1000, 0)
	step := func(stat string) Usage {
		write(t, dir, "stat", stat)
		m.measure(now)
		now = now.Add(interval)
		return m.Usage()
	}
	step("cpu 0 0 0 1000 500 0 0 0\ncpu0 0 0 0 1000 500 0 0 0\n")
	if u := step("cpu 0 0 0 1500 497 0 0 0\ncpu0 0 0 0 1500 497 0 0 0\n"); u.All.Seconds.Disk != 5 || !near(u.All.Now.Idle, 100) {
		t.Errorf("a counter fell: %+v", u.All)
	}
	now = now.Add(time.Hour)
	step("cpu 0 0 0 1600 500 0 0 0\ncpu1 0 0 0 100 0 0 0 0\n")
	if u := step("cpu 0 0 0 1700 500 0 500 0\ncpu1 0 0 0 100 0 0 500 0\n"); len(u.Processors) != 1 || !near(u.Processors[0].FifteenMinutes.Packets, 100) {
		t.Errorf("a processor that is new: %+v", u.Processors)
	}
}

// TestBusyProcessor keeps a real processor busy and asks which one it is.
func TestBusyProcessor(t *testing.T) {
	var allowed unix.CPUSet
	if err := unix.SchedGetaffinity(0, &allowed); err != nil {
		t.Fatal(err)
	}
	busy := 0
	for !allowed.IsSet(busy) {
		busy++
	}
	var stop atomic.Bool
	defer stop.Store(true)
	go func() {
		runtime.LockOSThread() // and never unlock it, so that the thread ends
		var one unix.CPUSet
		one.Set(busy)
		_ = unix.SchedSetaffinity(0, &one)
		for {
			if stop.Load() {
				return
			}
		}
	}()
	m := &Meter{Proc: "/proc"}
	m.measure(time.Now())
	l, err := m.Processes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m.measure(time.Now())
	i := slices.IndexFunc(l, func(p Process) bool { return p.PID == os.Getpid() })
	if i < 0 {
		t.Fatal("this process is missing")
	}
	if p := l[i]; p.Percent < 5 || p.Memory == 0 || p.User == "" || p.Kernel { // others may be busy too
		t.Errorf("this process: %+v", p)
	}
	u := m.Usage()
	i = slices.IndexFunc(u.Processors, func(p Processor) bool { return p.Name == fmt.Sprint(busy) })
	if i < 0 || u.Processors[i].Now.Programs < 40 {
		t.Errorf("processor %d: %+v", busy, u.Processors)
	}
}

func TestStrangeProcesses(t *testing.T) {
	dir := t.TempDir()
	const rest = " S 2 0 0 0 -1 0 0 0 0 0 150 50 0 0 20 0 1 0 500 0 0"
	write(t, dir, "uptime", "65.00 100.00\n")
	write(t, dir, "7/stat", "7 (a) b (c))"+rest)
	write(t, dir, "7/status", "Name:\tx\nUid:\t4294967294\t0\nVmRSS:\t   2 kB\nVmSwap:\t1 kB\n")
	write(t, dir, "8/stat", "")
	write(t, dir, "9/stat", "9 (short) S 1")
	l, err := (&Meter{Proc: dir}).Processes(context.Background())
	want := Process{PID: 7, Name: "a) b (c)", User: "4294967294", Kernel: true, Seconds: 2, Memory: 2048, Swapped: 1024, Uptime: 60}
	if err != nil || !slices.Equal(l, []Process{want}) {
		t.Errorf("got %+v, %v", l, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (&Meter{Proc: dir}).Processes(ctx); err == nil {
		t.Error("does not stop")
	}
}
