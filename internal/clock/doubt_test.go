package clock

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"
)

// steady is a clock that is always right.
type steady struct{}

func (steady) Slew(time.Duration, int, time.Duration) error { return nil }
func (steady) Step(time.Duration) error                     { return nil }
func (steady) Save(time.Time) error                         { return nil }

// TestSignaturesWaitForTheClock: servers that do not answer are no reason to trust it.
func TestSignaturesWaitForTheClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Client{Log: slog.New(slog.DiscardHandler), Kernel: steady{},
			Lookup: func(context.Context, string) ([]string, error) { return nil, errors.New("no route") }}
		if got := c.Doubt(); got != "" {
			t.Errorf("without servers: %s", got)
		}
		c.Configure([]string{"ntp.example"}, "")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go c.Run(ctx)
		synctest.Wait()
		if s := c.Status(); s.Problem == "" {
			t.Fatalf("it has not asked yet: %+v", s)
		}
		if c.Doubt() == "" {
			t.Error("the clock counts as right after a server did not answer")
		}
		// A user may know better, and other servers do not make that wrong.
		if err := c.Set(time.Now()); err != nil {
			t.Fatal(err)
		}
		c.Configure([]string{"other.example"}, "")
		if got := c.Doubt(); got != "" {
			t.Errorf("after it was set: %s", got)
		}
		cancel()
		synctest.Wait()
	})
}
