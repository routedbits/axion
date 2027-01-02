package maintenance

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/netif"
)

const (
	// quiet is the rate in bits per second below which an interface has no traffic that matters.
	// Sessions, monitoring and logins go on.
	quiet = 1e6
	// settle is how long the router must be without traffic, or have its routes again. Others need
	// time to choose another way, and the kernel to get a large table.
	settle = 30 * time.Second
	// enough is the share of the routes from before that must be there again. The internet is
	// never the same twice.
	enough = 0.9
	// goodbye is the longest time to tell the neighbors.
	goodbye = 30 * time.Second
	// leaving is how long the machine may go on after it was told to restart.
	leaving = 2 * time.Minute
	// trial is how much longer than its time the work may last while nobody has decided about new
	// software. That takes two minutes, and a restart.
	trial = 5 * time.Minute
)

// How the wait for the traffic to go has ended.
const (
	Drained     = "drained"
	TimedOut    = "timed-out"
	Interrupted = "interrupted" // something else has restarted the machine
)

// Restart is what is known about a restart that moves traffic away first. Work.Until is the longest
// time for the current one of its two parts.
type Restart struct {
	// Returning tells that the restart is over, or about to begin: whatever goes wrong with it,
	// the router then returns to service.
	Returning bool `json:"returning"`
	// Outcome is how the wait before the restart has ended, and Traffic the rate at that time.
	Outcome string  `json:"outcome,omitempty"`
	Traffic float64 `json:"bits_per_second,omitempty"`
	// Before are the sessions that were up, and their routes.
	Before []Before `json:"sessions_before"`
	// Boot tells whether the machine has restarted, and not only this daemon.
	Boot string `json:"boot,omitempty"`
	// Left is when the machine was told to restart, until it has.
	Left time.Time `json:"left,omitzero"`
}

// Before is a session before the restart.
type Before struct {
	Target
	Routes uint64 `json:"routes"`
}

// Progress is how far a restart is.
type Progress struct {
	// Interface is the one with the most traffic in a direction. It is missing while no rates are
	// known.
	Interface string  `json:"busiest_interface,omitempty"`
	Traffic   float64 `json:"bits_per_second"`
	Sessions  int     `json:"sessions"` // of those from before that are up
	Routes    uint64  `json:"routes"`   // that these have now
}

var errRestart = refused{errors.New("the router is in maintenance for a restart")}

// boot identifies the run of the machine. A container has the ID of its host, so the time when
// its first process started is part of it.
func (m *Manager) boot() string {
	id, _ := os.ReadFile(filepath.Join(m.Proc, "sys/kernel/random/boot_id")) // both are always there
	stat, _ := os.ReadFile(filepath.Join(m.Proc, "1/stat"))
	// The name before the last parenthesis may have anything in it.
	fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
	const start = 22 - 3 // counted from 1 in the manual, and the first one here is the third
	if len(fields) <= start {
		return strings.TrimSpace(string(id))
	}
	return strings.TrimSpace(string(id)) + " " + fields[start]
}

// Restart moves traffic away, restarts the machine when it is gone, and returns to service when the
// routes are there again. It waits for each of them, but not longer than a time.
func (m *Manager) Restart(ctx context.Context, text string, longest time.Duration) error {
	if err := bird.CheckShutdownText(text); err != nil {
		return refused{err}
	}
	m.change.Lock()
	defer m.change.Unlock()
	ctx = context.WithoutCancel(ctx) // whoever asked may be gone
	work := m.Work()
	if index(work, Target{}) >= 0 {
		return refused{errors.New("the router is in maintenance already")}
	}
	l, err := m.Routing.Sessions(ctx)
	if err != nil {
		return err
	}
	w, err := m.begin(work, Target{}, l)
	if err != nil {
		return err
	}
	w.Text, w.Until, w.Minutes = text, w.Since.Add(longest), int(longest.Minutes())
	w.Restart = &Restart{Boot: m.boot(), Before: []Before{}}
	for _, s := range l {
		if s.Up() {
			w.Restart.Before = append(w.Restart.Before, Before{neighbor(s), routes(s)})
		}
	}
	m.steady(false)
	if err := m.set(ctx, append(work, w)); err != nil {
		return err
	}
	m.Log.Info("traffic is moved away before a restart", "text", text, "minutes", w.Minutes)
	return nil
}

func routes(s *bird.Session) (n uint64) {
	for _, f := range s.Families {
		n += f.Imported
	}
	return n
}

// resume continues after this daemon or the machine has started. Work.Until is right already.
func (m *Manager) resume(w *Work, now time.Time) (changed bool) {
	r, boot := w.Restart, m.boot()
	if r == nil {
		return false
	}
	if r.Boot == boot {
		if !r.Left.IsZero() {
			r.Left = now // the clock may have been set
		}
		return false
	}
	if !r.Returning {
		r.Outcome = Interrupted
	}
	// However long the machine took to start, the routes get the whole time.
	r.Returning, r.Boot, r.Left, w.Until = true, boot, time.Time{}, now.Add(time.Duration(w.Minutes)*time.Minute)
	m.Log.Info("restarted for maintenance, waiting for routes", "before", r.Outcome, "minutes", w.Minutes)
	return true
}

// progress looks at the links and sessions, as far as they are known.
func progress(r *Restart, sessions []*bird.Session, links []netif.Link) (p Progress) {
	for _, l := range links {
		if l.Rates == nil {
			continue
		}
		if rate := max(l.Rates.RxBits, l.Rates.TxBits); p.Interface == "" || rate > p.Traffic {
			p.Interface, p.Traffic = l.Name, rate
		}
	}
	for _, b := range r.Before {
		if s := find(sessions, b.Target); s != nil {
			p.Sessions, p.Routes = p.Sessions+1, p.Routes+routes(s)
		}
	}
	return p
}

// find returns a session that is up.
func find(sessions []*bird.Session, t Target) *bird.Session {
	n := slices.IndexFunc(sessions, func(s *bird.Session) bool {
		return s.Up() && s.Instance == t.Instance && s.Neighbor == t.Neighbor
	})
	if n < 0 {
		return nil
	}
	return sessions[n]
}

// back tells whether all sessions have their routes again.
func (r *Restart) back(sessions []*bird.Session) bool {
	return !slices.ContainsFunc(r.Before, func(b Before) bool {
		s := find(sessions, b.Target)
		return s == nil || float64(routes(s)) < enough*float64(b.Routes)
	})
}

// steady tells whether something is true for long enough.
func (m *Manager) steady(now bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case !now:
		m.since = time.Time{}
	case m.since.IsZero():
		m.since = m.time()
	}
	return now && m.time().Sub(m.since) >= settle
}

// advance does the next step of a restart when its time has come. What cannot be asked is not as it
// should be, and the end of the wait comes anyway.
func (m *Manager) advance(ctx context.Context, w Work) {
	sessions, err := m.Routing.Sessions(ctx)
	links, err2 := m.Links()
	p := progress(w.Restart, sessions, links)
	late := !m.time().Before(w.Until)
	if !w.Restart.Returning {
		if done := m.steady(err2 == nil && p.Interface != "" && p.Traffic < quiet); done || late {
			m.restart(ctx, w, done, p)
		}
		return
	}
	if left := w.Restart.Left; !left.IsZero() {
		if m.time().Sub(left) >= leaving {
			m.Log.Error("the machine does not restart, returning to service")
			m.giveUp(ctx, w)
		}
		return
	}
	done := m.steady(err == nil && w.Restart.back(sessions))
	if !done && !late {
		return
	}
	if m.OnTrial != nil && m.OnTrial() && m.time().Sub(w.Until) < trial {
		return // a restart now would be one with traffic
	}
	if !m.giveUp(ctx, w) {
		return
	}
	if done {
		m.Log.Info("the routes are there again after the restart", "sessions", p.Sessions, "routes", p.Routes)
	} else {
		m.Log.Warn("routes are missing after the restart, and the longest time is over",
			"sessions", p.Sessions, "routes", p.Routes, "sessions_before", len(w.Restart.Before))
	}
}

// giveUp returns to service, unless this work is over already.
func (m *Manager) giveUp(ctx context.Context, w Work) bool {
	err := m.stop(ctx, w.Target, func(now Work) error {
		if now.Restart == nil || !now.Since.Equal(w.Since) {
			return errOther
		}
		return nil
	})
	if err != nil && !errors.Is(err, ErrRequest) {
		m.Log.Error("cannot return to service, trying again", "error", err)
	}
	return err == nil
}

// restart ends the sessions and restarts the machine.
func (m *Manager) restart(ctx context.Context, w Work, drained bool, p Progress) {
	left, err := m.leave(ctx, w, drained, p)
	if err != nil {
		m.steady(false) // not at once again
		if m.time().Before(w.Until) {
			m.Log.Warn("cannot restart, trying again", "error", err)
			return
		}
		m.Log.Error("cannot restart, returning to service", "error", err)
		m.giveUp(ctx, w)
		return
	}
	if !left {
		return
	}
	// Without the lock: if this hangs, the end of the work still comes.
	if err := m.Reboot(); err != nil {
		m.Log.Error("cannot restart the machine, returning to service", "error", err)
		m.giveUp(ctx, w)
	}
}

// leave prepares the restart, unless somebody has cancelled it. From then on nobody can.
func (m *Manager) leave(ctx context.Context, this Work, drained bool, p Progress) (bool, error) {
	m.change.Lock()
	defer m.change.Unlock()
	work := m.Work()
	n := index(work, Target{})
	if n < 0 || work[n].Restart == nil || !work[n].Since.Equal(this.Since) {
		return false, nil
	}
	w, r := &work[n], *work[n].Restart
	r.Returning, r.Left, r.Traffic, r.Outcome = true, m.time(), p.Traffic, TimedOut
	if drained {
		r.Outcome = Drained
	}
	w.Restart, w.Until = &r, m.time().Add(time.Duration(w.Minutes)*time.Minute)
	// This comes first. Whatever happens from here on, also an older version that starts
	// instead, finds work that ends by itself.
	if err := m.store(work); err != nil {
		return false, err
	}
	m.steady(false)
	if drained {
		m.Log.Info("the traffic is gone, restarting", "interface", p.Interface, "bits_per_second", int64(p.Traffic))
	} else {
		m.Log.Warn("there is still traffic, but the longest time is over, restarting", "interface", p.Interface, "bits_per_second", int64(p.Traffic))
	}
	ctx, cancel := context.WithTimeout(ctx, goodbye)
	defer cancel()
	if err := m.Routing.Shutdown(ctx, func(*bird.Session) bool { return true }, w.Text); err != nil {
		m.Log.Warn("cannot tell all neighbors about the maintenance", "error", err)
	}
	return true, nil
}
