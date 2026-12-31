package daemon

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestRepair(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		wanted, calls := make(chan struct{}, 1), 0
		problem := errors.New("still broken")
		go repair(ctx, wanted, true, time.Minute, func(context.Context) error { calls++; return problem })
		expect := func(what string, after time.Duration, want int) {
			t.Helper()
			time.Sleep(after)
			synctest.Wait()
			if calls != want {
				t.Errorf("%s: applied %d times, want %d", what, calls, want)
			}
		}
		expect("after a failed start", 150*time.Second, 2)
		problem = nil
		expect("works now", time.Hour, 3)
		wanted <- struct{}{}
		expect("a part has failed", time.Second, 4)
	})
}
