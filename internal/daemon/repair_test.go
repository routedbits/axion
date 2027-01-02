package daemon

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestRepair(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		wanted := make(chan struct{}, 1)
		var calls atomic.Int32
		var works atomic.Bool
		go repair(ctx, wanted, true, time.Minute, func(context.Context) error {
			calls.Add(1)
			if works.Load() {
				return nil
			}
			return errors.New("still broken")
		})
		expect := func(what string, after time.Duration, want int32) {
			t.Helper()
			time.Sleep(after)
			synctest.Wait()
			if n := calls.Load(); n != want {
				t.Errorf("%s: applied %d times, want %d", what, n, want)
			}
		}
		expect("after a failed start", 150*time.Second, 2)
		works.Store(true)
		expect("works now", time.Hour, 3)
		wanted <- struct{}{}
		expect("a part has failed", time.Second, 4)
	})
}
