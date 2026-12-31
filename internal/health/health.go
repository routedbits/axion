// Package health watches the processes of the router. init starts them again
// when they end; this package ends them when they are alive but do not work.
package health

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Names of the services.
const (
	Bird  = "bird"
	Axion = "axion"
)

const (
	checkInterval = 10 * time.Second
	checkTimeout  = 8 * time.Second
	maxFailures   = 6 // in a row, while the process does nothing
	// A process that works hard may have no time to answer: loading a full
	// table on a slow machine takes minutes. Ending it would only make it
	// start all over again.
	maxBusy     = 90   // failures in a row
	busyShare   = 0.05 // of the time of one CPU
	killAfter   = 10 * time.Second
	ticksPerSec = 100 // USER_HZ, the same on all platforms
)

// ErrUnknown is returned for services that do not exist.
var ErrUnknown = errors.New("there is no such service")

// Service is the state of a process.
type Service struct {
	Name     string  `json:"name"`
	PID      int     `json:"pid"` // 0 if it does not run
	User     string  `json:"user,omitempty"`
	Healthy  bool    `json:"healthy"`
	Problem  string  `json:"problem,omitempty"`
	Uptime   int64   `json:"uptime_seconds"`
	Restarts int     `json:"restarts"` // seen since the management daemon started
	Memory   int64   `json:"memory_bytes"`
	Swapped  int64   `json:"swapped_bytes"`
	CPU      float64 `json:"cpu_seconds"`
}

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

	interval, killAfter time.Duration // shorter in tests

	mu    sync.Mutex
	state map[string]*state
}

type state struct {
	pid, restarts int
	failures      int // in a row
	idle          int // how many of them without using the CPU
	cpu           float64
	checked       time.Time
	err           error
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

// Run checks the services until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	if m.interval == 0 {
		m.interval, m.killAfter = checkInterval, killAfter
	}
	dog := m.openWatchdog()
	defer dog.close()
	var wg sync.WaitGroup
	defer wg.Wait()
	// On its own: the watchdog must not wait for BIRD, or the machine restarts
	// because BIRD is slow.
	wg.Go(func() { m.every(ctx, func() { m.check(ctx, Bird) }) })
	m.every(ctx, func() {
		m.check(ctx, Axion)
		if !m.hangs(Axion) {
			dog.feed()
		}
	})
}

func (m *Monitor) every(ctx context.Context, do func()) {
	t := time.NewTicker(m.interval)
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
	pid := m.pid(name)
	usage := Service{PID: pid}
	if pid != 0 {
		m.usage(&usage)
	}
	c, cancel := context.WithTimeout(ctx, min(checkTimeout, m.interval))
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
			m.Log.Warn("service was restarted", "service", name, "pid", pid)
		}
		s.pid = pid
	}
	now := time.Now()
	busy := !s.checked.IsZero() && usage.CPU-s.cpu > busyShare*now.Sub(s.checked).Seconds()
	s.cpu, s.checked = usage.CPU, now
	switch {
	case err != nil:
		s.failures++
		if !busy {
			s.idle++
		}
	case s.failures > 1:
		m.Log.Info("service works again", "service", name)
		fallthrough
	default:
		s.failures, s.idle = 0, 0
	}
	s.err = err
	failures, hangs := s.failures, s.hangs()
	m.mu.Unlock()

	if failures == 1 || failures%maxFailures == 0 && failures > 0 {
		m.Log.Warn("service does not answer", "service", name, "times", failures, "busy", busy, "error", err)
	}
	if hangs {
		m.Log.Error("ending a service that does not answer", "service", name)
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
		time.AfterFunc(m.killAfter, func() {
			if m.pid(name) == pid {
				_ = unix.Kill(pid, unix.SIGKILL)
			}
		})
		return nil
	}
	return fmt.Errorf("%w: %q", ErrUnknown, name)
}

// Services describes all services.
func (m *Monitor) Services() ([]Service, error) {
	out := []Service{}
	for _, name := range []string{Bird, Axion} {
		s := Service{Name: name, PID: m.pid(name)}
		m.mu.Lock()
		if st := m.state[name]; st != nil {
			s.Restarts, s.Healthy = st.restarts, st.err == nil && s.PID != 0
			if st.err != nil {
				s.Problem = st.err.Error()
			}
		}
		m.mu.Unlock()
		if s.PID != 0 {
			m.usage(&s)
		}
		out = append(out, s)
	}
	return out, nil
}

// usage reads what the kernel knows about a process. It may end meanwhile.
func (m *Monitor) usage(s *Service) {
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
		case "VmRSS":
			s.Memory = kib << 10
		case "VmSwap":
			s.Swapped = kib << 10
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

type watchdog struct{ f *os.File }

const watchdogTimeout = 60 // seconds

func (m *Monitor) openWatchdog() watchdog {
	if m.Watchdog == "" {
		return watchdog{}
	}
	f, err := os.OpenFile(m.Watchdog, os.O_WRONLY, 0)
	if err != nil {
		m.Log.Warn("there is no watchdog, nothing restarts a machine that hangs", "error", err)
		return watchdog{}
	}
	if err := unix.IoctlSetPointerInt(int(f.Fd()), unix.WDIOC_SETTIMEOUT, watchdogTimeout); err != nil {
		m.Log.Warn("the watchdog keeps its default timeout", "error", err)
	}
	m.Log.Info("watchdog is active", "seconds", watchdogTimeout)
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
