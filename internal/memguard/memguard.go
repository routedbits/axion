// Package memguard keeps the router usable when its memory does not suffice
// for the routing tables. A machine in that state does not fail: it spends all
// of its time on moving memory around, for hours, and answers nobody.
//
// The guard ends BIRD, which has the memory, and lets it start with all BGP
// sessions down, and without RPKI data. Neighbors then use other paths, and administrators can log in.
// The sessions get another chance later, after longer and longer pauses.
package memguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/supervise"
)

// DefaultRetry is the first pause; each further one takes twice as long.
const DefaultRetry = 5 * time.Minute

const (
	interval = 2 * time.Second
	// The share of time in which nothing at all could run for want of memory.
	// Little free memory alone is no reason: a table that just fits is fine.
	stalled = 40.0 // percent
	// Loading a table that just fits stalls a slow machine half of the time for
	// more than a minute, but then it is done.
	patience = 2 * time.Minute
	// From here on it does not get better any more. A fast machine takes less
	// than a minute to get here, and soon after that it stands still: nothing
	// runs, not even this.
	severe         = 70.0 // percent
	severePatience = 10 * time.Second
	// It stood still if this did not run for so long.
	frozen = 10 * time.Second
	// If it goes on without BGP, something else has the memory.
	lastResort = 5 * time.Minute
	maxPause   = time.Hour
	// Without trouble for this long, the pauses start from the beginning.
	forget = time.Hour
	// A machine that has this problem from the start must not boot in circles
	// too fast for anybody to log in.
	minUptime = 15 * time.Minute
)

// Status describes the memory of the machine and what the guard has done.
type Status struct {
	// Inactive is why the guard does nothing. Empty if it works.
	Inactive string `json:"inactive,omitempty"`
	// Stalled is the percentage of the last ten seconds in which nothing
	// could run for want of memory.
	Stalled float64 `json:"stalled_percent"`
	// HeldUntil is when BGP and RPKI may start again, missing if they may.
	HeldUntil time.Time `json:"bgp_held_until,omitzero"`
	Stops     int       `json:"stops"` // without a long time between them
	LastStop  time.Time `json:"last_stop,omitzero"`
	Reason    string    `json:"reason,omitempty"` // of the last stop
}

// Guard implements what the package describes.
type Guard struct {
	Proc string // /proc
	File string // remembers the state if this process restarts
	// Events is the file memory.events of the control group of BIRD, which has
	// a limit of its own.
	Events string
	Log    *slog.Logger
	// PID returns the process ID of BIRD, or 0.
	PID func() int
	// Apply makes BIRD use Held.
	Apply  func(ctx context.Context) error
	Reboot func() error

	now  func() time.Time // for tests
	kill func(pid int) error

	mu       sync.Mutex
	disabled bool
	retry    time.Duration
	state    Status
	since    time.Time // when the machine began to stall
	worse    time.Time // and to do so severely
	last     time.Time // when this ran
	pid      int
	kills    uint64
	limited  uint64 // how often BIRD was ended at its limit
	started  bool
}

// Configure sets whether the guard acts, and the first pause.
func (g *Guard) Configure(enabled bool, retry time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.disabled, g.retry = !enabled, retry
}

// Unavailable sets why the guard does not run here.
func (g *Guard) Unavailable(why string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.state.Inactive = why
}

// Load reads what an earlier process has left. It must run before the
// configuration is applied.
func (g *Guard) Load() {
	b, err := os.ReadFile(g.File)
	if err == nil {
		g.mu.Lock()
		err = json.Unmarshal(b, &g.state)
		g.mu.Unlock()
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		g.Log.Warn("cannot read the state of the memory protection", "error", err)
	}
}

// Held tells whether BGP sessions and RPKI servers must stay down.
func (g *Guard) Held() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.state.HeldUntil.IsZero()
}

// Status returns the current state.
func (g *Guard) Status() Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.state
	if g.disabled && s.Inactive == "" {
		s.Inactive = "disabled by the configuration"
	}
	return s
}

// Resume lets BGP sessions start now.
func (g *Guard) Resume(ctx context.Context) error {
	if !g.Held() {
		return errors.New("BGP and RPKI are not stopped")
	}
	g.Log.Info("BGP and RPKI may start again")
	g.mu.Lock()
	g.state.HeldUntil, g.since = time.Time{}, time.Time{}
	g.save()
	g.mu.Unlock()
	return g.Apply(ctx)
}

// Run watches the memory until ctx ends.
func (g *Guard) Run(ctx context.Context) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		done := supervise.Busy(ctx)
		g.step(ctx)
		done()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (g *Guard) init() {
	if g.now == nil {
		g.now = time.Now
	}
	if g.kill == nil {
		g.kill = func(pid int) error { return unix.Kill(pid, unix.SIGKILL) }
	}
}

type action int

const (
	nothing action = iota
	stop
	resume
	reboot
)

func (g *Guard) step(ctx context.Context) {
	g.init()
	what, pid, why := g.decide()
	var err error
	switch what {
	case nothing:
		return
	case resume:
		err = g.Resume(ctx)
	case reboot:
		g.Log.Error("out of memory even without BGP and RPKI, rebooting", "reason", why)
		err = g.Reboot()
	case stop:
		g.Log.Error("out of memory: stopping BGP and RPKI to keep the router usable", "reason", why, "until", g.Status().HeldUntil.UTC().Format("2006-01-02 15:04:05 UTC"))
		// Not asked nicely, because it has no time to answer. init starts it
		// again; until Apply has run it may begin to open sessions.
		if pid != 0 {
			err = g.kill(pid)
			if errors.Is(err, unix.ESRCH) {
				err = nil // it has just ended
			}
		}
		err = errors.Join(err, g.Apply(ctx))
	}
	if err != nil && ctx.Err() == nil {
		g.Log.Error("memory protection failed", "error", err)
	}
}

func (g *Guard) decide() (what action, pid int, why string) {
	now := g.now()
	share, err := pressure(filepath.Join(g.Proc, "pressure", "memory"))
	kills, limited := g.oomKills(), count(g.Events, "oom_kill ")
	pid = g.PID()

	g.mu.Lock()
	defer g.mu.Unlock()
	killed := g.started && (limited > g.limited || kills > g.kills && pid != g.pid)
	g.started, g.kills, g.limited, g.pid = true, kills, limited, pid
	g.state.Stalled, g.state.Inactive = share, ""
	if err != nil {
		g.state.Inactive = "the kernel does not measure memory pressure"
	}
	if share < stalled {
		g.since = time.Time{}
	} else if g.since.IsZero() {
		g.since = now
	}
	if share < severe {
		g.worse = time.Time{}
	} else if g.worse.IsZero() {
		g.worse = now
	}
	stood := !g.last.IsZero() && now.Sub(g.last) >= frozen && share >= stalled
	g.last = now
	held := !g.state.HeldUntil.IsZero()
	long := func(d time.Duration) bool { return !g.since.IsZero() && now.Sub(g.since) >= d }
	switch {
	case g.disabled:
		if held {
			return resume, 0, ""
		}
	case held && long(lastResort) && now.Sub(g.state.LastStop) >= lastResort && g.uptime() > minUptime:
		return reboot, 0, fmt.Sprintf("stalled %.0f %% of the time", share)
	case held && !now.Before(g.state.HeldUntil) && g.since.IsZero():
		return resume, 0, ""
	case held:
	case killed:
		return stop, pid, g.hold(now, "the kernel had to end the routing daemon")
	case stood:
		return stop, pid, g.hold(now, "the machine was stalled by insufficient memory")
	case long(patience), !g.worse.IsZero() && now.Sub(g.worse) >= severePatience:
		return stop, pid, g.hold(now, fmt.Sprintf("all processes were stalled by insufficient memory for %.0f %% of the time", share))
	case g.state.Stops > 0 && now.Sub(g.state.LastStop) > maxPause+forget:
		g.state.Stops = 0
		g.save()
	}
	return nothing, 0, ""
}

// hold needs the lock.
func (g *Guard) hold(now time.Time, reason string) string {
	pause := g.retry
	if pause == 0 {
		pause = DefaultRetry
	}
	for range g.state.Stops {
		pause = min(2*pause, max(maxPause, g.retry))
	}
	g.state.Stops++
	g.state.LastStop, g.state.HeldUntil, g.state.Reason = now, now.Add(pause), reason
	g.since, g.worse = time.Time{}, time.Time{}
	g.save()
	return reason
}

// save needs the lock.
func (g *Guard) save() {
	b, err := json.Marshal(g.state)
	if err == nil {
		err = engine.WriteFileAtomic(g.File, b, 0o600)
	}
	if err != nil {
		g.Log.Warn("cannot save the state of the memory protection", "error", err)
	}
}

// pressure reads the share of the last ten seconds in which all processes had
// to wait for memory.
func pressure(file string) (float64, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return 0, err
	}
	_, full, _ := strings.Cut(string(b), "full avg10=")
	val, _, _ := strings.Cut(full, " ")
	return strconv.ParseFloat(val, 64)
}

// oomKills counts the processes that the kernel has ended.
func (g *Guard) oomKills() uint64 {
	return count(filepath.Join(g.Proc, "vmstat"), "oom_kill ")
}

// count reads a number from a file with a name and a number in each line, or 0.
func count(file, name string) uint64 {
	b, _ := os.ReadFile(file)
	_, rest, _ := strings.Cut("\n"+string(b), "\n"+name)
	val, _, _ := strings.Cut(rest, "\n")
	n, _ := strconv.ParseUint(val, 10, 64)
	return n
}

func (g *Guard) uptime() time.Duration {
	b, _ := os.ReadFile(filepath.Join(g.Proc, "uptime")) // 0 if unknown
	val, _, _ := strings.Cut(string(b), " ")
	s, _ := strconv.ParseFloat(val, 64)
	return time.Duration(s * float64(time.Second))
}
