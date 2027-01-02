package cli

import (
	"cmp"
	"context"
	"errors"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/supervise"
)

func runConfigure(s *Shell, ctx context.Context) error {
	x, err := client.Get[api.LockStatus](ctx, s.Client, "/v1/config/lock", nil)
	if err != nil {
		return err
	}
	if x.Lock != nil {
		s.printf("Warning: %s (%s) has locked the configuration since %s. You can look at it, but not change it.\n",
			x.Lock.User, x.Lock.From, x.Lock.Since.Local().Format(time.DateTime))
	}
	s.configuring, s.path = true, nil
	return nil
}

// runExclusive locks the configuration until the shell leaves configuration
// mode or ends.
func runExclusive(s *Shell, ctx context.Context) error {
	// It outlives this command.
	held, cancel := context.WithCancel(context.WithoutCancel(ctx))
	got, over := make(chan api.Lock, 1), make(chan struct{})
	c := *s.Client
	ended := supervise.Result("cli", func() error {
		defer close(over)
		return client.Stream(held, &c, "POST", "/v1/config/lock", nil, nil, func(l api.Lock) error {
			got <- l // there is only one
			return nil
		})
	})
	select {
	case l := <-got:
		s.Client.SetLock(l.ID)
		s.unlock, s.unlocked = cancel, over
		s.locked(true)
	case err := <-ended:
		cancel()
		if err == nil {
			err = errors.New("the router did not lock the configuration")
		}
		return err
	case <-ctx.Done():
		cancel()
		return ctx.Err()
	}
	s.configuring, s.path = true, nil
	s.printf("Nobody else can change the configuration until you leave configuration mode.\nChanges that you have not committed by then are discarded.\n")
	return nil
}

// holdsLock tells whether the lock is there and nobody has cleared it.
func (s *Shell) holdsLock() bool {
	if s.unlock == nil {
		return false
	}
	select {
	case <-s.unlocked:
		return false
	default:
		return true
	}
}

// release gives up the lock, if there is one.
func (s *Shell) release(ctx context.Context) {
	if s.unlock == nil {
		return
	}
	// Asking makes sure that it is gone when this returns. If that fails, the
	// end of the connection does it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.Client.Do(ctx, "DELETE", "/v1/config/lock", nil, nil, nil); errors.Is(err, client.ErrNotSent) {
		return // only shown, so it still has the lock
	}
	s.unlock()
	s.unlock = nil
	s.locked(false)
	s.Client.SetLock("")
}

func showLock(s *Shell, ctx context.Context) error {
	x, err := client.Get[api.LockStatus](ctx, s.Client, "/v1/config/lock", nil)
	if err != nil {
		return err
	}
	return s.show(x, func() {
		l := []api.Lock{}
		if x.Lock != nil {
			l = append(l, *x.Lock)
		}
		s.list([]field{{name: "User"}, {name: "From"}, lasting, {name: "Since", rank: 4}}, each(l, func(x api.Lock) []string {
			return []string{x.User, cmp.Or(x.From, none), since(x.Since), utc(x.Since)}
		}))
	})
}

func clearLock(s *Shell, ctx context.Context) error {
	if err := s.Client.Do(ctx, "DELETE", "/v1/config/lock", nil, nil, nil); err != nil {
		return err
	}
	s.printf("Cleared. Changes that were not committed are discarded.\n")
	return nil
}
