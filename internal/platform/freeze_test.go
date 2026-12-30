package platform

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/guest"
)

func TestFreezeEndsByItself(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		frozen := false
		r := &Root{freezeFunc: func(_ string, on bool) error {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case on && frozen:
				return unix.EBUSY
			case !on && !frozen:
				return unix.EINVAL
			}
			frozen = on
			return nil
		}}
		state := func() bool { mu.Lock(); defer mu.Unlock(); return frozen }
		var got []int
		note := func(n int, err error) {
			t.Helper()
			if err != nil {
				t.Error(err)
			}
			got = append(got, n)
		}
		note(r.Thaw())
		note(r.Freeze())
		if _, err := r.Freeze(); err == nil {
			t.Error("frozen twice")
		}
		note(r.Thaw())
		time.Sleep(guest.FreezeLimit / 2)
		note(r.Freeze())
		// The timer of the first time must not end the second one early.
		time.Sleep(guest.FreezeLimit - time.Second)
		if !state() {
			t.Error("ended too early")
		}
		time.Sleep(2 * time.Second)
		if state() {
			t.Error("still frozen")
		}
		note(r.Thaw())
		if want := []int{0, 1, 1, 1, 0}; !slices.Equal(got, want) {
			t.Errorf("%v", got)
		}
	})
}

func TestFreezeWhereThereIsNothing(t *testing.T) {
	c := &Root{Stop: func() {}}
	if _, err := c.Freeze(); !errors.Is(err, ErrContainer) {
		t.Error(err)
	}
	if _, err := c.Thaw(); !errors.Is(err, ErrContainer) {
		t.Error(err)
	}
	memory := &Root{freezeFunc: func(string, bool) error { return unix.EOPNOTSUPP }}
	if n, err := memory.Freeze(); n != 0 || err != nil {
		t.Error(n, err)
	}
	if n, err := (&Root{Config: "/nonexistent"}).Freeze(); n != 0 || err == nil {
		t.Error(n, err)
	}
}
