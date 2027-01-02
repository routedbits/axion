// Package clock keeps the clock of the machine right with NTP servers. The
// kernel turns the measured differences into small corrections of its speed;
// this package measures, and does not believe a server that others contradict.
package clock

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/supervise"
)

const (
	port         = "123"
	answerTime   = 3 * time.Second
	addressesPer = 4 // of a name like pool.ntp.org
	maxSources   = 12
	// Larger differences are not corrected by changing the speed of the
	// clock, which would take hours.
	stepBeyond = 128 * time.Millisecond
	minPoll    = 64 * time.Second
	maxPoll    = 1024 * time.Second
	retry      = 16 * time.Second // until the clock is right for the first time
	// The kernel slows down or speeds up more gently for longer intervals.
	pollShift = 4
	// Without an answer for this long, the clock counts as not synchronized.
	stale = 4 * maxPoll
)

// Kernel is the clock itself.
type Kernel interface {
	// Slew corrects a small difference by and by. constant is the time
	// constant, precision what is known about the remaining error.
	Slew(offset time.Duration, constant int, precision time.Duration) error
	// Step sets the clock forward or back.
	Step(offset time.Duration) error
	// Save writes a time to the hardware clock, for the next start.
	Save(t time.Time) error
}

// Source is a server and its last answer.
type Source struct {
	Name     string        `json:"name"`
	Address  string        `json:"address,omitempty"`
	Stratum  int           `json:"stratum,omitempty"`
	Offset   time.Duration `json:"offset_ns"` // what this clock is behind
	Delay    time.Duration `json:"delay_ns"`
	Selected bool          `json:"selected"` // agrees with the majority
	Error    string        `json:"error,omitempty"`

	distance time.Duration // the largest possible error of Offset
}

// Status is the state of the clock.
type Status struct {
	Now          time.Time     `json:"now"`
	Synchronized bool          `json:"synchronized"`
	Configured   bool          `json:"configured"` // there are servers, and the clock can be set here
	Offset       time.Duration `json:"offset_ns"`  // at the last measurement
	LastSync     time.Time     `json:"last_sync,omitzero"`
	Sources      []Source      `json:"sources"`
	Problem      string        `json:"problem,omitempty"`
}

// Client follows NTP servers.
type Client struct {
	Log    *slog.Logger
	Kernel Kernel
	// Unavailable, if set, is why the clock cannot be set here.
	Unavailable string
	// Lookup finds the addresses of a name.
	Lookup func(ctx context.Context, name string) ([]string, error)
	// Dial connects from a routing instance.
	Dial func(ctx context.Context, instance, network, address string) (net.Conn, error)

	mu       sync.Mutex
	servers  []string
	instance string
	changed  chan struct{}
	status   Status
	synced   time.Time // monotonic
	jump     bool      // a large difference has been seen once
	set      int       // how often a user has set the clock
	right    bool      // somebody has set the clock since the start
}

func (c *Client) signal() chan struct{} {
	if c.changed == nil {
		c.changed = make(chan struct{}, 1)
	}
	return c.changed
}

// Configure sets the servers and the routing instance to reach them from.
func (c *Client) Configure(servers []string, instance string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if slices.Equal(servers, c.servers) && instance == c.instance {
		return
	}
	c.servers, c.instance = servers, instance
	c.status, c.synced = Status{}, time.Time{}
	select {
	case c.signal() <- struct{}{}:
	default:
	}
}

// ErrTime is returned for times that cannot be right.
var ErrTime = errors.New("expected a time from 2020 to 2099 such as \"2026-12-30 14:05:00\", in UTC, or with an offset: 2026-12-30T14:05:00+01:00")

// Parse reads a time that a user has typed.
func Parse(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339, time.DateTime, "2006-01-02 15:04", "2006-01-02T15:04:05", "2006-01-02T15:04"} {
		if t, err := time.Parse(layout, s); err == nil && t.UTC().Year() >= 2020 && t.UTC().Year() < 2100 {
			return t, nil
		}
	}
	return time.Time{}, ErrTime
}

// Set sets the clock by hand. If there are NTP servers, they are asked right
// away, and what they say counts.
func (c *Client) Set(t time.Time) error {
	if c.Unavailable != "" {
		return errors.New(c.Unavailable)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	offset := time.Until(t)
	if err := c.Kernel.Step(offset); err != nil {
		return fmt.Errorf("set the clock: %w", err)
	}
	c.Log.Warn("the clock was set by hand", "offset", offset)
	if err := c.Kernel.Save(t); err != nil {
		c.Log.Warn("the hardware clock keeps the old time, which counts after a restart", "error", err)
	}
	c.set++
	c.right = true
	c.synced, c.jump = time.Time{}, false
	c.status.Offset, c.status.LastSync = 0, time.Time{}
	select {
	case c.signal() <- struct{}{}:
	default:
	}
	return nil
}

// Status returns the state of the clock.
func (c *Client) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.status
	s.Now, s.Sources = time.Now(), append([]Source{}, s.Sources...)
	s.Synchronized = !c.synced.IsZero() && time.Since(c.synced) < stale
	s.Configured = c.Unavailable == "" && len(c.servers) > 0
	switch {
	case c.Unavailable != "":
		s.Problem = c.Unavailable
	case len(c.servers) == 0:
		s.Problem = "no NTP server is configured"
	}
	return s
}

// Doubt returns why the time could be wrong, or "". Without NTP servers, and where the
// clock cannot be set, nobody knows better than the clock of the machine.
func (c *Client) Doubt() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.right || len(c.servers) == 0 || c.Unavailable != "" {
		return ""
	}
	return "the clock has not been set by an NTP server yet"
}

// Run follows the servers until ctx ends.
func (c *Client) Run(ctx context.Context) {
	c.mu.Lock()
	changed := c.signal()
	c.mu.Unlock()
	poll := minPoll
	for {
		select {
		case <-changed: // what follows uses the new servers
		default:
		}
		c.mu.Lock()
		servers, instance := c.servers, c.instance
		c.mu.Unlock()
		wait := time.Duration(1<<63 - 1)
		if len(servers) > 0 && c.Unavailable == "" {
			wait = retry
			done := supervise.Busy(ctx)
			offset, err := c.round(ctx, servers, instance, poll)
			done()
			if err == nil {
				// Ask less often while the clock is good.
				if offset.Abs() < 5*time.Millisecond {
					poll = min(2*poll, maxPoll)
				} else {
					poll = minPoll
				}
				wait = poll
			} else if c.Status().Synchronized {
				wait = minPoll
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
			poll = minPoll
		case <-time.After(wait):
		}
	}
}

// round asks all servers once and corrects the clock.
func (c *Client) round(ctx context.Context, servers []string, instance string, poll time.Duration) (time.Duration, error) {
	c.mu.Lock()
	set := c.set
	c.mu.Unlock()
	sources := c.ask(ctx, servers, instance)
	best, err := choose(sources)
	c.mu.Lock()
	if set != c.set { // these differences are to another time
		err = errors.New("the clock was set meanwhile")
	}
	c.mu.Unlock()
	if err == nil {
		err = c.correct(best, poll)
	}
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !slices.Equal(servers, c.servers) || instance != c.instance || set != c.set {
		return 0, errors.New("configured anew")
	}
	was := c.status.Problem
	c.status.Sources, c.status.Problem = sources, ""
	if err != nil {
		c.status.Problem = err.Error()
		if was != c.status.Problem {
			c.Log.Warn("cannot synchronize the clock", "error", err)
		}
		return 0, err
	}
	if c.synced.IsZero() || was != "" {
		c.Log.Info("the clock is synchronized", "server", best.Name, "address", best.Address, "offset", best.Offset)
	}
	c.synced, c.right = time.Now(), true
	c.status.Offset, c.status.LastSync = best.Offset, c.synced
	return best.Offset, nil
}

var errJump = errors.New("the servers suddenly say something else, asking again before the clock is set")

func (c *Client) correct(s Source, poll time.Duration) error {
	if s.Offset.Abs() <= stepBeyond {
		c.jump = false
		constant := -pollShift
		for d := poll / time.Second; d > 1; d /= 2 {
			constant++
		}
		return c.Kernel.Slew(s.Offset, constant, s.distance)
	}
	c.mu.Lock()
	first := c.synced.IsZero()
	c.mu.Unlock()
	if !first && !c.jump {
		c.jump = true
		return errJump
	}
	c.jump = false
	c.Log.Warn("setting the clock", "offset", s.Offset, "server", s.Name)
	return c.Kernel.Step(s.Offset)
}

func (c *Client) ask(ctx context.Context, servers []string, instance string) []Source {
	var out []Source
	for _, name := range servers {
		if _, err := netip.ParseAddr(name); err == nil {
			out = append(out, Source{Name: name, Address: name})
			continue
		}
		look, cancel := context.WithTimeout(ctx, 2*answerTime)
		l, err := c.Lookup(look, name)
		cancel()
		if err != nil {
			out = append(out, Source{Name: name, Error: err.Error()})
			continue
		}
		for _, a := range l[:min(len(l), addressesPer)] {
			out = append(out, Source{Name: name, Address: a})
		}
	}
	out = out[:min(len(out), maxSources)]
	var wg sync.WaitGroup
	for i := range out {
		s := &out[i]
		if s.Error != "" {
			continue
		}
		wg.Add(1)
		supervise.Go("ntp", func() {
			defer wg.Done()
			s.Error = "internal error, see the log" // if this panics
			ctx, cancel := context.WithTimeout(ctx, answerTime)
			defer cancel()
			conn, err := c.Dial(ctx, instance, "udp", net.JoinHostPort(s.Address, port))
			if err == nil {
				err = measure(ctx, conn, s)
				_ = conn.Close()
			}
			if s.Error = ""; err != nil {
				s.Error = err.Error()
				if ne := net.Error(nil); errors.As(err, &ne) && ne.Timeout() {
					s.Error = "no answer"
				}
			}
		})
	}
	wg.Wait()
	return out
}

// choose finds the sources whose possible times overlap, and among them the
// one that knows it best. They must be more than half of those that answer.
// If there are several names, each has one vote, no matter how many addresses it
// stands for: whoever controls one of them must not outvote the others.
func choose(sources []Source) (Source, error) {
	type edge struct {
		at    time.Duration
		open  bool
		voter string
	}
	single := !slices.ContainsFunc(sources, func(s Source) bool { return s.Name != sources[0].Name })
	voters := map[string]int{} // and how many of their sources have the time in question
	var edges []edge
	var why []string
	for _, s := range sources {
		if s.Error != "" {
			why = append(why, fmt.Sprintf("%s: %s", cmp.Or(s.Address, s.Name), s.Error))
			continue
		}
		voter := s.Name
		if single {
			voter = s.Address
		}
		voters[voter] = 0
		edges = append(edges, edge{s.Offset - s.distance, true, voter}, edge{s.Offset + s.distance, false, voter})
	}
	answers := len(voters)
	if answers == 0 {
		return Source{}, fmt.Errorf("no usable server: %s", strings.Join(why, "; "))
	}
	slices.SortFunc(edges, func(a, b edge) int {
		if a.at == b.at && a.open != b.open {
			if a.open {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.at, b.at)
	})
	most, now := 0, 0
	var from, to time.Duration
	for i, e := range edges {
		if !e.open {
			if voters[e.voter]--; voters[e.voter] == 0 {
				now--
			}
			continue
		}
		if voters[e.voter]++; voters[e.voter] == 1 {
			now++
		}
		if now > most {
			most, from, to = now, e.at, edges[i+1].at // the last edge is never an opening one
		}
	}
	if 2*most <= answers {
		return Source{}, fmt.Errorf("the servers disagree: only %d of %d have the same time", most, answers)
	}
	best := -1
	for i := range sources {
		s := &sources[i]
		if s.Error != "" || s.Offset-s.distance > to || s.Offset+s.distance < from {
			continue
		}
		s.Selected = true
		if best < 0 || s.distance < sources[best].distance {
			best = i
		}
	}
	return sources[best], nil
}
