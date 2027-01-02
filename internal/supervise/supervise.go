// Package supervise runs the parts of the daemon, so that one that fails does not
// take the others with it. Nothing else starts goroutines, except for timers; a test
// ensures that.
//
// It catches panics and notices what hangs. It cannot catch everything: when the
// memory runs out, or two goroutines write to one map, the whole process ends.
package supervise

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"runtime/debug"
	"slices"
	"sync"
	"time"
)

const (
	firstPause = time.Second
	lastPause  = 5 * time.Minute
	// goodTime is how long a part must work until its failures are forgotten.
	goodTime = 10 * time.Minute
	// busyLimit is for one piece of work. The longest, to obtain a certificate, has
	// five minutes. Too short would be worse than too long.
	busyLimit = 10 * time.Minute
	// grace is how long a part has to stop when it is told to. It may be waiting for a
	// commit that fails, which takes up to two minutes, and then for one of its own.
	grace = 5 * time.Minute
)

// Part describes something that runs in the background.
type Part struct {
	Name string
	Help string
	// Interrupts says what users notice when it is restarted. Empty for nothing.
	Interrupts string
	// Run works until ctx ends. If it returns nil earlier, it has nothing more to
	// do. After an error or a panic it is called again.
	Run func(ctx context.Context) error
}

// Status is the state of a part.
type Status struct {
	Part
	Since    time.Time // of the start; zero while it waits for the next one
	Done     bool      // it has nothing more to do
	Restarts int
	Error    string // the last one
}

// Supervisor runs parts. The zero value and nil work, too.
type Supervisor struct {
	Log *slog.Logger
	// Exit ends the process: the last resort if a part neither works nor stops.
	Exit func()
	// Again is called before a part runs again. What it was doing may be half done.
	Again func()

	firstPause, grace, busyLimit time.Duration // shorter in tests

	mu    sync.Mutex
	parts map[string]*Handle
}

// Handle controls one part.
type Handle struct {
	stop    context.CancelFunc
	restart chan struct{}
	done    chan struct{}

	mu     sync.Mutex
	status Status
}

// Stop ends the part and waits until it has.
func (h *Handle) Stop() {
	h.stop()
	<-h.done
}

// Go runs a part until ctx ends or it is stopped.
func (s *Supervisor) Go(ctx context.Context, p Part) *Handle {
	if s == nil {
		s = &Supervisor{}
	}
	ctx, stop := context.WithCancel(ctx)
	h := &Handle{stop: stop, restart: make(chan struct{}, 1), done: make(chan struct{}), status: Status{Part: p}}
	s.mu.Lock()
	if s.parts == nil {
		s.parts = map[string]*Handle{}
	}
	s.parts[p.Name] = h
	s.mu.Unlock()
	go func() {
		defer close(h.done)
		defer func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.parts[p.Name] == h {
				delete(s.parts, p.Name)
			}
		}()
		defer stop()
		s.keep(ctx, h)
	}()
	return h
}

// Status lists all parts by name.
func (s *Supervisor) Status() []Status {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Status
	for _, name := range slices.Sorted(maps.Keys(s.parts)) {
		h := s.parts[name]
		h.mu.Lock()
		out = append(out, h.status)
		h.mu.Unlock()
	}
	return out
}

// Restart starts a part anew. It returns false if there is none of that name.
func (s *Supervisor) Restart(name string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	h := s.parts[name]
	s.mu.Unlock()
	if h == nil {
		return false
	}
	select {
	case h.restart <- struct{}{}:
	default: // it is about to
	}
	return true
}

func (s *Supervisor) log() *slog.Logger {
	if s.Log == nil {
		return slog.Default()
	}
	return s.Log
}

var errRestart = errors.New("restarted on request")

// keep calls a part again whenever it fails.
func (s *Supervisor) keep(ctx context.Context, h *Handle) {
	log := s.log().With("part", h.status.Name)
	first := orDefault(s.firstPause, firstPause)
	pause, said := first, ""
	for runs := 0; ; runs++ {
		if runs > 0 && s.Again != nil {
			s.Again()
		}
		begin := time.Now()
		h.set(func(x *Status) { x.Since, x.Done = begin, false })
		err := s.once(ctx, h, log)
		if ctx.Err() != nil {
			return
		}
		if time.Since(begin) > goodTime {
			pause, said = first, ""
		}
		var again <-chan time.Time // never, if it is done
		switch {
		case errors.Is(err, errRestart):
			log.Warn("restarting on request")
			h.set(func(x *Status) { x.Restarts++ })
			pause, said = first, ""
			continue
		case err == nil:
			h.set(func(x *Status) { x.Done = true })
		default:
			h.set(func(x *Status) { x.Since, x.Error = time.Time{}, err.Error() })
			if err.Error() != said { // not the same again and again
				said = err.Error()
				log.Error("a part of the daemon failed, starting it again", "error", err, "pause", pause)
			}
			again = time.After(pause)
			pause = min(2*pause, lastPause)
		}
		select {
		case <-ctx.Done():
			return
		case <-again:
		case <-h.restart:
		}
		h.set(func(x *Status) { x.Restarts++ })
	}
}

func (h *Handle) set(f func(*Status)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f(&h.status)
}

type key struct{}

// once calls a part and returns why it ended.
func (s *Supervisor) once(ctx context.Context, h *Handle, log *slog.Logger) error {
	w := &watch{limit: orDefault(s.busyLimit, busyLimit), stuck: make(chan struct{}, 1)}
	own, cancel := context.WithCancel(context.WithValue(ctx, key{}, w))
	defer cancel()
	end := make(chan error, 1)
	// Each time a goroutine of its own: a part may lock its thread.
	go func() { end <- catch(log, func() error { return h.status.Run(own) }) }()
	var why error
	select {
	case err := <-end:
		return err
	case <-ctx.Done():
		why = ctx.Err()
	case <-h.restart:
		why = errRestart
	case <-w.stuck:
		why = fmt.Errorf("it did not finish its work within %v", w.limit)
	}
	cancel()
	select {
	case <-end:
	case <-time.After(orDefault(s.grace, grace)):
		log.Error("a part of the daemon hangs and cannot be stopped, restarting the daemon", "reason", why)
		h.set(func(x *Status) { x.Since, x.Error = time.Time{}, "it hangs" })
		if s.Exit != nil {
			s.Exit()
		}
		<-end // two of them at once would be worse than none
	}
	return why
}

// watch notices work that does not end.
type watch struct {
	limit time.Duration
	stuck chan struct{}
}

// Busy tells the supervisor that a part has begun a piece of work. If the function
// that it returns is not called in time, the part hangs and is started again. A
// part that waits for something to do is not busy.
func Busy(ctx context.Context) (done func()) {
	w, _ := ctx.Value(key{}).(*watch)
	if w == nil {
		return func() {}
	}
	t := time.AfterFunc(w.limit, func() {
		select {
		case w.stuck <- struct{}{}:
		default:
		}
	})
	return func() { t.Stop() }
}

// Loop adapts a function that only returns when ctx ends.
func Loop(run func(ctx context.Context)) func(context.Context) error {
	return func(ctx context.Context) error {
		run(ctx)
		if ctx.Err() == nil {
			return errors.New("it ended for no reason")
		}
		return nil
	}
}

// catch calls f and turns a panic into an error.
func catch(log *slog.Logger, f func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			log.Error("panic", "error", p, "stack", string(debug.Stack()))
			err = fmt.Errorf("panic: %v", p)
		}
	}()
	return f()
}

// Guard calls f. A panic is logged and ends only f.
func Guard(what string, f func()) {
	_ = catch(slog.Default().With("part", what), func() error { f(); return nil })
}

// Go calls f in the background, for work that belongs to a request or to a part, and
// ends with it. A panic is logged and ends only f.
func Go(what string, f func()) { go Guard(what, f) }

// Result calls f in the background and sends what it returns. A panic is an error.
func Result(what string, f func() error) <-chan error {
	out := make(chan error, 1)
	go func() { out <- catch(slog.Default().With("part", what), f) }()
	return out
}

func orDefault(d, def time.Duration) time.Duration {
	if d == 0 {
		return def
	}
	return d
}
