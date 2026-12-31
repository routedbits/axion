// Package gateway notices gateways that do not answer although the link to them
// is up, such as those behind the bridge of a hypervisor.
package gateway

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/probe"
	"github.com/routedbits/axion/internal/supervise"
	"github.com/routedbits/axion/internal/vrf"
)

// Check says what to ask, and when to believe the answers.
type Check struct {
	Instance  string        `json:"instance,omitempty"`
	Interface string        `json:"interface,omitempty"`
	Address   netip.Addr    `json:"address"`
	Interval  time.Duration `json:"interval_ns"`
	Failures  int           `json:"failures"`  // in a row, until it counts as down
	Successes int           `json:"successes"` // in a row, until it counts as up again
}

// Status is what is known about a gateway.
type Status struct {
	Check
	Up    bool      `json:"up"`
	Since time.Time `json:"since"`
	RTT   float64   `json:"rtt_ms,omitempty"` // of the last answer
	Lost  uint64    `json:"lost"`
	Sent  uint64    `json:"sent"`
}

const (
	timeout = time.Second // of a single probe
	retry   = 5 * time.Second
)

// Tracker watches gateways. They count as up until the opposite is known, so
// that nothing waits for it at the start.
type Tracker struct {
	Log   *slog.Logger
	Probe func(ctx context.Context, o probe.Options, emit func(probe.Result) error) error
	// Changed is called when Down has other answers than before, and again
	// after errors.
	Changed func(ctx context.Context) error

	mu     sync.Mutex
	known  map[Check]*state
	gone   map[target]memory // not watched any more
	wanted chan struct{}     // a check is new
	news   chan struct{}
}

// target is a gateway, however it is asked.
type target struct {
	instance, device string
	address          netip.Addr
}

func (c Check) target() target { return target{c.Instance, c.Interface, c.Address} }

// memory is the last state of a gateway. A commit that fails or is not confirmed
// removes checks and brings them back.
type memory struct {
	up    bool
	since time.Time
	until time.Time
}

const remember = 15 * time.Minute

type state struct {
	Status
	streak int                // results in a row that contradict Up
	stop   context.CancelFunc // nil until it runs
}

// New returns a tracker that does nothing before Run.
func New(log *slog.Logger) *Tracker {
	return &Tracker{Log: log, Probe: probe.Run, known: map[Check]*state{}, gone: map[target]memory{}, wanted: make(chan struct{}, 1), news: make(chan struct{}, 1)}
}

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default: // one is waiting already
	}
}

// Configure sets what to watch. Whatever was watched before keeps its state, also
// if it is asked in another way now: a dead gateway must not get traffic because
// of a commit.
func (t *Tracker) Configure(l []Check) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	maps.DeleteFunc(t.gone, func(_ target, m memory) bool { return now.After(m.until) })
	for c, s := range t.known {
		t.gone[c.target()] = memory{s.Up, s.Since, now.Add(remember)}
	}
	maps.DeleteFunc(t.known, func(c Check, s *state) bool {
		gone := !slices.Contains(l, c)
		if gone && s.stop != nil {
			s.stop()
		}
		return gone
	})
	for _, c := range l {
		if t.known[c] == nil {
			s := Status{Check: c, Up: true, Since: now}
			if m, ok := t.gone[c.target()]; ok {
				s.Up, s.Since = m.up, m.since
			}
			t.known[c] = &state{Status: s}
			signal(t.wanted)
		}
	}
	for _, c := range l {
		delete(t.gone, c.target())
	}
}

// Down tells whether a gateway is known not to answer.
func (t *Tracker) Down(c Check) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.known[c]
	return s != nil && !s.Up
}

// Status lists all gateways that are watched.
func (t *Tracker) Status() []Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := []Status{}
	for _, s := range t.known {
		out = append(out, s.Status)
	}
	slices.SortFunc(out, func(a, b Status) int {
		return cmp.Or(strings.Compare(a.Instance, b.Instance), a.Address.Compare(b.Address), strings.Compare(a.Interface, b.Interface),
			cmp.Compare(a.Interval, b.Interval), cmp.Compare(a.Failures, b.Failures), cmp.Compare(a.Successes, b.Successes))
	})
	return out
}

// Run watches until ctx ends.
func (t *Tracker) Run(ctx context.Context) {
	defer t.end()
	var again <-chan time.Time
	for {
		t.start(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.wanted:
			continue
		case <-t.news:
		case <-again:
		}
		again = nil
		done := supervise.Busy(ctx)
		err := t.Changed(ctx)
		done()
		if err != nil && ctx.Err() == nil {
			t.Log.Error("cannot change the routes of a gateway", "error", err)
			again = time.After(retry)
		}
	}
}

// end lets the next Run start all of them again.
func (t *Tracker) end() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, s := range t.known {
		if s.stop != nil {
			s.stop()
			s.stop = nil
		}
	}
}

func (t *Tracker) start(ctx context.Context) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for c, s := range t.known {
		if s.stop == nil {
			own, stop := context.WithCancel(ctx)
			s.stop = stop
			supervise.Go("gateway-checks", func() {
				for own.Err() == nil { // it only returns early after a panic
					supervise.Guard("gateway-checks", func() { t.watch(own, c, s) })
					select {
					case <-own.Done():
					case <-time.After(retry):
					}
				}
			})
		}
	}
}

func (t *Tracker) watch(ctx context.Context, c Check, s *state) {
	o := probe.Options{Target: c.Address, Device: cmp.Or(c.Interface, vrf.Device(c.Instance)), Interval: c.Interval, Timeout: timeout}
	for ctx.Err() == nil {
		// It returns if it cannot ask. Then it starts anew, because an interface
		// that was created again is another one for a socket.
		_ = t.Probe(ctx, o, func(r probe.Result) error {
			if r.Kind == probe.Failed {
				return errors.New(r.Detail)
			}
			t.add(s, r.Kind == probe.Reply, r.RTT)
			return nil
		})
		select {
		case <-ctx.Done():
		case <-time.After(c.Interval):
			t.add(s, false, 0)
		}
	}
}

func (t *Tracker) add(s *state, ok bool, rtt float64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	s.Sent++
	if ok {
		s.RTT = rtt
	} else {
		s.Lost++
	}
	if ok == s.Up {
		s.streak = 0
		return
	}
	if s.streak++; s.streak < map[bool]int{true: s.Successes, false: s.Failures}[ok] {
		return
	}
	s.Up, s.Since, s.streak = ok, time.Now(), 0
	if t.known[s.Check] != s {
		return // nobody wants to know any more
	}
	args := []any{"address", s.Address, "interface", s.Interface, "instance", s.Instance}
	if ok {
		t.Log.Info("a gateway answers again", args...)
	} else {
		t.Log.Warn("a gateway does not answer", args...)
	}
	signal(t.news)
}
