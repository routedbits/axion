package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/supervise"
)

var errIdle = errors.New("logged out, as no key was pressed")

// idle ends the session after some minutes without a key. It asks for their number
// again and again: whoever sets it wants to get rid of a session that is open.
func (s *Shell) idle(ctx context.Context, c *client.Client, prompt io.Writer, minute time.Duration) {
	k, minutes := s.screen.keys, 0
	var end time.Time // after a warning
	for {
		if x, err := client.Get[api.Session](ctx, c, "/v1/session", nil); err == nil {
			minutes = x.IdleMinutes
		}
		wait := minute
		limit := time.Duration(minutes) * minute
		early := min(minute, limit/2) // when the warning comes
		switch left := limit - k.idle(); {
		case limit == 0:
			k.stay()
		case left > early:
			k.stay()
			wait = min(wait, left-early)
		case k.warning() == "": // also if the limit has just become shorter than this
			end, wait = time.Now().Add(early), early
			text, full := k.warn(end)
			// A terminal that takes no more output must not keep the session.
			supervise.Go("cli", func() {
				if full { // whatever covers the screen shows it again when it draws
					columns, lines := size(s.screen)
					_, _ = fmt.Fprintf(s.screen, "\a\x1b7\x1b[%d;1H\x1b[7m%s\x1b[0m\x1b8", lines, pad(clip(text, columns), columns))
					return
				}
				_, _ = fmt.Fprintf(prompt, "\a%s\n", text)
			})
		case time.Now().Before(end):
			wait = time.Until(end)
		case k.expire():
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// endless notes that the running command goes on until the user stops it, so that it
// does not keep the session open.
func (s *Shell) endless() {
	if s.screen != nil {
		s.screen.keys.mu.Lock()
		defer s.screen.keys.mu.Unlock()
		s.screen.keys.endless = true
	}
}

func (s *Shell) locked(yes bool) {
	if s.screen != nil {
		s.screen.keys.mu.Lock()
		defer s.screen.keys.mu.Unlock()
		s.screen.keys.locked = yes
	}
}

// idle is for how long the user could have pressed a key and did not. A command that
// ends by itself is waited for.
func (k *keys) idle() time.Duration {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.waits() {
		k.used, k.leaving = time.Now(), ""
	}
	return time.Since(k.used)
}

// warn returns what to tell the user, and whether something covers the screen.
func (k *keys) warn(at time.Time) (text string, full bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.leaving = "No key was pressed: you will be logged out at " + at.Format(time.TimeOnly) + "."
	if k.locked {
		k.leaving += " Changes that are not committed are discarded."
	}
	return k.leaving, k.live != nil
}

// stay takes a warning back.
func (k *keys) stay() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.leaving = ""
}

func (k *keys) warning() string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.leaving
}

// idled tells whether the session has ended because nobody used it.
func (k *keys) idled() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return errors.Is(k.err, errIdle)
}

// expire ends the input for good, and what waits for it. It does not if a key was
// pressed or a command has begun in the last moment.
func (k *keys) expire() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.leaving == "" || !k.waits() {
		return false
	}
	k.err, k.closed, k.queue = errIdle, true, nil
	if k.live != nil {
		close(k.live)
		k.live = nil
	}
	if k.interrupt != nil && !k.reading {
		k.interrupt()
	}
	k.changed.Broadcast()
	return true
}

// waits tells whether it is up to the user that something happens.
func (k *keys) waits() bool { return k.reading || k.live != nil || k.endless }
