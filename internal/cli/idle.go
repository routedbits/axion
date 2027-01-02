package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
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

// watch ends the session when somebody has ended the login. The router answers when that
// happens, or after a minute.
func (s *Shell) watch(ctx context.Context, c *client.Client) {
	for {
		if err := s.over(ctx, c, true); err != nil {
			s.screen.keys.end(err)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(watchPause): // also for routers that answer at once
		}
	}
}

const watchPause = 5 * time.Second

// over returns the reason if the login is not valid any more.
func (s *Shell) over(ctx context.Context, c *client.Client, wait bool) error {
	q := url.Values{}
	if wait {
		q.Set("wait", "true")
	} else { // also after what was running was cancelled
		var cancel func()
		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), watchPause)
		defer cancel()
	}
	if _, err := client.Get[api.Session](ctx, c, "/v1/session", q); client.IsUnauthorized(err) {
		return err
	}
	return nil
}

// Because adds to the end of a command that somebody has ended the login, if over says so.
// An error of the router is kept, for example why a commit has failed.
func Because(err, over error) error {
	var e *client.Error
	switch {
	case over == nil:
		return err
	case errors.As(err, &e) && !client.IsUnauthorized(err):
		return errors.Join(over, err) // the 401 first, for IsUnauthorized
	}
	return over
}

// endless notes that the running command goes on until the user stops it, so that it
// does not keep the session open.
func (s *Shell) endless() {
	if s.screen != nil {
		s.screen.keys.mu.Lock()
		defer s.screen.keys.mu.Unlock()
		k := s.screen.keys
		k.endless = true
		if k.err != nil && k.interrupt != nil { // the user has gone before it began
			k.interrupt()
		}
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
	k.leaving = "No key was pressed: you will be logged out at " + at.UTC().Format("15:04:05 UTC") + "."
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

// gone tells that there will be no more keys, in contrast to Ctrl-D, after which the user may
// still answer a question.
func (k *keys) gone() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.err != nil && len(k.queue) == 0
}

// expire ends the input for good, and what waits for it. It does not if a key was
// pressed or a command has begun in the last moment.
func (k *keys) expire() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.leaving == "" || !k.waits() {
		return false
	}
	k.finish(errIdle)
	return true
}

// end ends the input in any case, and what goes on until the user stops it. Other
// commands come to their end, so that their result is known.
func (k *keys) end(err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.finish(err)
}

// ended returns why the login has ended elsewhere, or nil.
func (k *keys) ended() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if client.IsUnauthorized(k.err) {
		return k.err
	}
	return nil
}

func (k *keys) finish(err error) {
	waits := k.waits()
	k.err, k.closed, k.queue = err, true, nil
	if k.live != nil {
		close(k.live)
		k.live = nil
	}
	if k.interrupt != nil && !k.reading && waits {
		k.interrupt()
	}
	k.changed.Broadcast()
}

// endsByHand tells whether the last command goes on until the user stops it.
func (k *keys) endsByHand() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.endless
}

// waits tells whether it is up to the user that something happens.
func (k *keys) waits() bool { return k.reading || k.live != nil || k.endless }
