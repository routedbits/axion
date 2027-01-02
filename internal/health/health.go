// Package health watches the processes of the router. init starts them again
// when they end; this package ends them when they are alive but do not work.
package health

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/supervise"
)

// Names of the services.
const (
	Bird  = "bird"
	Axion = "axion"
)

const (
	checkInterval = 10 * time.Second
	checkTimeout  = 8 * time.Second
	maxFailures   = 6 // in a row, while the process does nothing and wants nothing
	// A process that works hard may have no time to answer: loading a full
	// table on a slow machine takes minutes. Ending it would only make it
	// start all over again.
	maxBusy     = 90   // failures in a row
	busyShare   = 0.05 // of the time of one CPU
	killAfter   = 10 * time.Second
	ticksPerSec = 100 // USER_HZ, the same on all platforms
	// Percent of a limit from which on it is logged, and below which it is over.
	nearLimit, belowLimit = 70, 60
	// The daemon starts anew if it uses more than a quarter of the memory of the
	// machine alone, or 75 % of its limit. It never needs less than leastMemory.
	restartAt   = 75
	leastMemory = 24 << 20
	// Seconds that it must have run for that: the first time, and at most.
	minUptime, maxUptime = 120, 3600
)

// ErrUnknown is returned for services that do not exist.
var ErrUnknown = errors.New("there is no such service")

// Service is the state of a process, or of a part of the management daemon.
type Service struct {
	Name string `json:"name"`
	Help string `json:"description"`
	// Part is set for what is not a process of its own. The PID and what it uses
	// are unknown then, because Go does not measure them.
	Part bool `json:"part"`
	// Interrupts says what a restart interrupts, if anything.
	Interrupts string  `json:"interrupts,omitempty"`
	Idle       bool    `json:"idle"`                 // it has nothing more to do
	LastError  string  `json:"last_error,omitempty"` // it may be over
	PID        int     `json:"pid"`                  // 0 if it does not run
	User       string  `json:"user,omitempty"`
	Healthy    bool    `json:"healthy"`
	Problem    string  `json:"problem,omitempty"`
	Uptime     int64   `json:"uptime_seconds"`
	Restarts   int     `json:"restarts"` // seen since the management daemon started
	Memory     int64   `json:"memory_bytes"`
	Swapped    int64   `json:"swapped_bytes"`
	CPU        float64 `json:"cpu_seconds"`
	// Limit is missing if there is none.
	Limit *Limit `json:"memory_limit,omitempty"`

	own int64 // memory of the process alone, without the program and other files
}

// Limit is what a service and what belongs to it may use together. The kernel ends
// the largest of its processes when they need more.
type Limit struct {
	Max  int64 `json:"max_bytes"`
	Used int64 `json:"used_bytes"` // without what the kernel can take back at once
	// Ends counts processes that were ended for want of memory since the machine
	// started: at the limit, or because the whole machine had none left.
	Ends int64 `json:"ends"`
}

// Percent tells how close to the limit the service is.
func (l Limit) Percent() float64 { return 100 * float64(l.Used) / float64(l.Max) }

// Monitor watches BIRD and the management daemon, which it is a part of.
type Monitor struct {
	Proc    string // /proc
	PIDFile string // of BIRD
	Log     *slog.Logger
	// Checks return an error if the service does not answer.
	Checks map[string]func(ctx context.Context) error
	// Exit ends this process, so that init starts it again.
	Exit func()
	// NoRestart, if set, is why the management daemon cannot be restarted.
	NoRestart error
	// Watchdog is the device that resets the machine unless it hears from
	// this process regularly. Empty for none.
	Watchdog string
	// Groups is where the kernel limits memory, with one directory per service.
	Groups string
	// File remembers what was logged about them, if this process restarts.
	File string
	// Busy tells whether a restart of this process would interrupt a commit.
	Busy func() bool
	// Wanted returns how much memory the administrator gave this process for the log.
	Wanted func() int64
	// Parts are those of the management daemon.
	Parts *supervise.Supervisor

	interval, killAfter time.Duration // shorter in tests

	mu    sync.Mutex
	state map[string]*state
	again again

	over bool // too much memory at the last check; only Run uses it
}

type state struct {
	pid, restarts int
	failures      int // in a row
	idle          int // how many of them without using the CPU
	cpu           float64
	checked       time.Time
	err           error
	near          bool  // to its limit, and that was logged
	ends          int64 // that were logged
	known         bool  // whether ends is
}

// PID returns the process ID of a service, or 0.
func (m *Monitor) PID(name string) int { return m.pid(name) }

func (m *Monitor) pid(name string) int {
	if name == Axion {
		return os.Getpid()
	}
	b, _ := os.ReadFile(m.PIDFile) // no file, no process
	pid, _ := strconv.Atoi(string(bytes.TrimSpace(b)))
	if pid < 1 || errors.Is(unix.Kill(pid, 0), unix.ESRCH) {
		return 0
	}
	return pid
}

// RunBird checks BIRD until ctx ends. It is on its own: the watchdog must not wait for
// BIRD, or the machine restarts because BIRD is slow.
func (m *Monitor) RunBird(ctx context.Context) {
	m.every(ctx, func() { m.check(ctx, Bird) })
}

// Run checks the management daemon until ctx ends, and feeds the watchdog.
func (m *Monitor) Run(ctx context.Context) {
	dog := m.openWatchdog()
	defer dog.close()
	m.recall(m.Log.With("part", "watchdog"))
	m.every(ctx, func() {
		m.check(ctx, Axion)
		if !m.hangs(Axion) {
			dog.feed()
		}
	})
}

func (m *Monitor) every(ctx context.Context, do func()) {
	t := time.NewTicker(cmp.Or(m.interval, checkInterval))
	defer t.Stop()
	for {
		do()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Monitor) hangs(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.state[name]
	return s != nil && s.hangs()
}

func (s *state) hangs() bool { return s.idle >= maxFailures || s.failures >= maxBusy }

func (m *Monitor) check(ctx context.Context, name string) {
	pid, log := m.pid(name), m.Log.With("part", map[string]string{Axion: "watchdog", Bird: "bird-watchdog"}[name])
	usage := Service{Name: name, PID: pid}
	if pid != 0 {
		m.usage(&usage)
	}
	if name == Axion && m.leaks(usage, log) {
		m.Exit()
		return
	}
	c, cancel := context.WithTimeout(ctx, min(checkTimeout, cmp.Or(m.interval, checkInterval)))
	err := m.Checks[name](c)
	cancel()
	if ctx.Err() != nil {
		return
	}
	m.mu.Lock()
	if m.state == nil {
		m.state = map[string]*state{}
	}
	s := m.state[name]
	if s == nil {
		s = &state{}
		m.state[name] = s
	}
	if pid != s.pid && pid != 0 {
		if s.pid != 0 {
			s.restarts++
			log.Warn("service was restarted", "service", name, "pid", pid)
		}
		s.pid = pid
	}
	now := time.Now()
	busy := !s.checked.IsZero() && usage.CPU-s.cpu > busyShare*now.Sub(s.checked).Seconds()
	s.cpu, s.checked = usage.CPU, now
	switch {
	case err != nil:
		s.failures++
		// This process looks for itself at the moment, so it always seems to want one.
		if !busy && (name == Axion || !m.wantsCPU(pid)) {
			s.idle++
		}
	case s.failures > 1:
		log.Info("service works again", "service", name)
		fallthrough
	default:
		s.failures, s.idle = 0, 0
	}
	m.limits(name, usage.Limit, s, log)
	s.err = err
	failures, hangs := s.failures, s.hangs()
	m.mu.Unlock()

	if failures == 1 || failures%maxFailures == 0 && failures > 0 {
		log.Warn("service does not answer", "service", name, "times", failures, "busy", busy, "error", err)
	}
	if hangs {
		log.Error("ending a service that does not answer", "service", name)
		if name == Axion {
			m.Exit()
		} else if pid != 0 {
			_ = unix.Kill(pid, unix.SIGKILL) // may just have ended
		}
		m.mu.Lock()
		s.failures, s.idle = 0, 0
		m.mu.Unlock()
	}
}

// Restart ends a service in an orderly way; init starts it again.
func (m *Monitor) Restart(name string) error {
	switch name {
	case Axion:
		if m.NoRestart != nil {
			return m.NoRestart
		}
		m.Log.Warn("restarting on request", "service", name)
		time.AfterFunc(time.Second, m.Exit) // after the answer
		return nil
	case Bird:
		pid := m.pid(name)
		if pid == 0 {
			return errors.New("it is not running, and will be started any moment")
		}
		m.Log.Warn("restarting on request", "service", name)
		if err := unix.Kill(pid, unix.SIGTERM); err != nil {
			return err
		}
		time.AfterFunc(cmp.Or(m.killAfter, killAfter), func() {
			if m.pid(name) == pid {
				_ = unix.Kill(pid, unix.SIGKILL)
			}
		})
		return nil
	}
	if m.Parts.Restart(name) {
		return nil
	}
	return fmt.Errorf("%w: %q", ErrUnknown, name)
}

// Services describes all services.
func (m *Monitor) Services() ([]Service, error) {
	out := []Service{}
	for _, s := range []Service{
		{Name: Bird, Help: "Routing", Interrupts: "all BGP sessions"},
		{Name: Axion, Help: "Management", Interrupts: "management; routing continues"},
	} {
		name := s.Name
		s.PID = m.pid(name)
		m.mu.Lock()
		if st := m.state[name]; st != nil {
			s.Restarts, s.Healthy = st.restarts, st.err == nil && s.PID != 0
			if st.err != nil {
				s.Problem = st.err.Error()
			}
		}
		if n := m.again.Times; n > 0 && name == Axion {
			s.LastError = fmt.Sprintf("needed too much memory and was started again (%d in total since the machine started)", n)
		}
		m.mu.Unlock()
		if s.PID != 0 {
			m.usage(&s)
		}
		out = append(out, s)
	}
	for _, p := range m.Parts.Status() {
		s := Service{Name: p.Name, Help: p.Help, Part: true, Interrupts: p.Interrupts, Idle: p.Done, Restarts: p.Restarts, LastError: p.Error}
		if s.Healthy = !p.Since.IsZero(); s.Healthy {
			s.Uptime = int64(time.Since(p.Since).Seconds())
		} else {
			s.Problem = p.Error
		}
		out = append(out, s)
	}
	return out, nil
}

// again is what the daemon leaves for the next one when it starts anew because it
// needs too much memory.
type again struct {
	Times int   `json:"times"`
	Row   int   `json:"row"` // of them without a long time between
	Used  int64 `json:"used_mib"`
	Max   int64 `json:"allowed_mib"`
	Told  bool  `json:"told"` // the log of the daemon that wrote this is gone
}

func (m *Monitor) againFile() string { return m.File + ".again" }

// recall logs that the previous daemon needed too much memory.
func (m *Monitor) recall(log *slog.Logger) {
	b, err := os.ReadFile(m.againFile())
	if err != nil {
		return // it did not
	}
	var a again
	if err := json.Unmarshal(b, &a); err != nil {
		log.Warn("cannot tell why the daemon was started again", "error", err)
		return
	}
	m.mu.Lock()
	m.again = a
	m.mu.Unlock()
	if !a.Told {
		log.Error("the management daemon needed too much memory and was started again", "times", a.Times, "used_mib", a.Used, "allowed_mib", a.Max)
		a.Told = true
		m.remember(a, log)
	}
}

func (m *Monitor) remember(a again, log *slog.Logger) {
	b, _ := json.Marshal(a) // cannot fail
	if err := engine.WriteFileAtomic(m.againFile(), b, 0o600); err != nil {
		log.Warn("cannot save why the daemon starts again", "error", err)
	}
}

// most is what this process may use alone, or 0 if nobody knows.
func (m *Monitor) most(l *Limit) int64 {
	if m.Groups == "" {
		return 0 // in a container, others decide
	}
	b, _ := os.ReadFile(filepath.Join(m.Proc, "meminfo"))
	var total int64
	for l := range strings.Lines(string(b)) {
		if rest, ok := strings.CutPrefix(l, "MemTotal:"); ok {
			kib, _ := strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), "kB")), 10, 64)
			total = kib << 10
		}
	}
	if total == 0 {
		return 0
	}
	most := max(total/4, leastMemory)
	if m.Wanted != nil {
		most += m.Wanted()
	}
	if l != nil {
		most = min(most, l.Max/100*restartAt)
	}
	return most
}

// leaks tells whether this process should start anew, because it needs far
// more memory than usual. Waiting for the kernel is no alternative: a machine without
// memory first reads the same parts of the program from the disk again and again, and
// does nothing else.
//
// Only the memory of this process counts, and what of it is compressed. What its
// children and the firewall in the kernel need would not be less after a restart.
func (m *Monitor) leaks(s Service, log *slog.Logger) bool {
	m.mu.Lock()
	a := m.again
	m.mu.Unlock()
	// If it needs so much all the time, restarts would only repeat, and nobody could log
	// in. So the pauses grow.
	pause := min(int64(minUptime)<<min(a.Row, 10), maxUptime)
	most := m.most(s.Limit)
	over := func(s Service) bool { return most > 0 && s.own >= most }
	if !over(s) || s.Uptime < pause {
		m.over = false
		return false
	}
	debug.FreeOSMemory() // it may have been needed for a moment only
	m.usage(&s)
	if !over(s) {
		m.over = false
		return false
	}
	if !m.over { // it may still be in use, for a commit or an answer
		m.over = true
		return false
	}
	if m.Busy != nil && m.Busy() {
		return false
	}
	if a.Row++; s.Uptime > 2*maxUptime {
		a.Row = 1
	}
	a.Times, a.Used, a.Max, a.Told = a.Times+1, s.own>>20, most>>20, false
	m.remember(a, log)
	log.Error("the management daemon needs too much memory, starting it again", "used_mib", a.Used, "allowed_mib", a.Max)
	return true
}

// limits warns before a service reaches its limit, and says why it was ended. It
// needs the lock.
func (m *Monitor) limits(name string, l *Limit, s *state, log *slog.Logger) {
	if l == nil {
		return
	}
	file := m.File + "." + name
	if !s.known {
		b, _ := os.ReadFile(file) // none, if nothing was ended
		s.ends, _ = strconv.ParseInt(string(b), 10, 64)
		s.known = true
	}
	if l.Ends > s.ends {
		s.ends = l.Ends
		log.Error("the kernel terminated a process of a service because of insufficient memory", "service", name, "times", l.Ends, "limit_mib", l.Max>>20)
		if err := os.WriteFile(file, strconv.AppendInt(nil, l.Ends, 10), 0o600); err != nil {
			log.Warn("this will be logged again after a restart", "error", err)
		}
	}
	switch p := l.Percent(); {
	case p >= nearLimit && !s.near:
		s.near = true
		log.Warn("a service has nearly reached its memory limit", "service", name, "used_mib", l.Used>>20, "limit_mib", l.Max>>20)
	case p < belowLimit:
		s.near = false
	}
}

// limit reads the limit of a service, or returns nil if it has none.
func (m *Monitor) limit(name string) *Limit {
	if m.Groups == "" {
		return nil
	}
	read := func(file, key string) int64 {
		b, _ := os.ReadFile(filepath.Join(m.Groups, name, file)) // 0 if it is missing
		for l := range strings.Lines(string(b)) {
			if rest, ok := strings.CutPrefix(l, key); ok {
				n, _ := strconv.ParseInt(strings.TrimSpace(rest), 10, 64) // "max" for none
				return n
			}
		}
		return 0
	}
	l := &Limit{Max: read("memory.max", ""), Ends: read("memory.events", "oom_kill ")}
	if l.Max == 0 {
		return nil
	}
	// Files in memory (shmem) count as files, but cannot be taken back.
	l.Used = max(read("memory.current", "")-read("memory.stat", "file ")+read("memory.stat", "shmem ")-read("memory.stat", "slab_reclaimable "), 0)
	return l
}

// usage reads what the kernel knows about a process. It may end meanwhile.
func (m *Monitor) usage(s *Service) {
	s.Limit, s.own = m.limit(s.Name), 0
	dir := filepath.Join(m.Proc, strconv.Itoa(s.PID))
	status, _ := os.ReadFile(filepath.Join(dir, "status"))
	for l := range strings.Lines(string(status)) {
		key, val, _ := strings.Cut(l, ":")
		kib, _ := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(val), " kB"), 10, 64)
		switch key {
		case "Uid":
			id, _, _ := strings.Cut(strings.TrimSpace(val), "\t")
			if s.User = id; id != "" {
				if u, err := user.LookupId(id); err == nil {
					s.User = u.Username
				}
			}
		case "RssAnon":
			s.own += kib << 10
		case "VmRSS":
			s.Memory = kib << 10
		case "VmSwap":
			s.Swapped = kib << 10
			s.own += kib << 10
		}
	}
	stat, _ := os.ReadFile(filepath.Join(dir, "stat"))
	_, rest, _ := strings.Cut(string(stat), ") ") // the name may contain spaces
	f := strings.Fields(rest)
	up, _ := os.ReadFile(filepath.Join(m.Proc, "uptime"))
	if u := strings.Fields(string(up)); len(f) > 19 && len(u) > 0 {
		utime, _ := strconv.ParseFloat(f[11], 64)
		stime, _ := strconv.ParseFloat(f[12], 64)
		start, _ := strconv.ParseFloat(f[19], 64)
		now, _ := strconv.ParseFloat(u[0], 64)
		s.CPU, s.Uptime = (utime+stime)/ticksPerSec, int64(now-start/ticksPerSec)
	}
}

// wantsCPU tells whether a thread of a process runs or waits for a processor. On a machine
// that has none to spare, or whose host takes the time away, a process that works cannot be
// told from one that hangs by the time it has used.
func (m *Monitor) wantsCPU(pid int) bool {
	threads, _ := filepath.Glob(filepath.Join(m.Proc, strconv.Itoa(pid), "task", "*", "stat"))
	return slices.ContainsFunc(threads, func(file string) bool {
		b, _ := os.ReadFile(file)             // it may have ended
		i := bytes.LastIndex(b, []byte(") ")) // the name may contain anything
		return i >= 0 && bytes.HasPrefix(b[i+2:], []byte("R"))
	})
}

type watchdog struct{ f *os.File }

const watchdogTimeout = 60 // seconds

func (m *Monitor) openWatchdog() watchdog {
	if m.Watchdog == "" {
		return watchdog{}
	}
	log := m.Log.With("part", "watchdog")
	f, err := os.OpenFile(m.Watchdog, os.O_WRONLY, 0)
	if err != nil {
		log.Warn("there is no watchdog, nothing restarts a machine that hangs", "error", err)
		return watchdog{}
	}
	if err := unix.IoctlSetPointerInt(int(f.Fd()), unix.WDIOC_SETTIMEOUT, watchdogTimeout); err != nil {
		log.Warn("the watchdog keeps its default timeout", "error", err)
	}
	log.Info("watchdog is active", "seconds", watchdogTimeout)
	return watchdog{f}
}

func (w watchdog) feed() {
	if w.f != nil {
		_, _ = w.f.Write([]byte{0}) // the machine resets if this keeps failing
	}
}

// close stops the watchdog, for an orderly end.
func (w watchdog) close() {
	if w.f != nil {
		_, _ = w.f.WriteString("V")
		_ = w.f.Close()
	}
}

// RecordCrashes makes a crash of this process leave its trace in a file, and
// logs the one that the last crash left.
func RecordCrashes(file string, log *slog.Logger) {
	if b, err := os.ReadFile(file); err == nil && len(b) > 0 {
		log.Error("the management daemon had crashed", "trace", string(b[:min(len(b), 16<<10)]))
	}
	f, err := os.Create(file)
	if err == nil {
		err = errors.Join(debug.SetCrashOutput(f, debug.CrashOptions{}), f.Close())
	}
	if err != nil {
		log.Warn("crashes will not be recorded", "error", err)
	}
}
