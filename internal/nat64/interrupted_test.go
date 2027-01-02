package nat64

import (
	"errors"
	"os"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestInterrupted loads the programs while signals arrive, as the Go runtime sends them to its
// own threads. The kernel then stops checking the program, and wants to be asked again.
func TestInterrupted(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	o := Options{Prefix: WellKnown, Clients: 10, Share: 10}
	start := time.Now()
	for range 3 {
		k, err := load(o)
		if errors.Is(err, errRights) {
			t.Skip(err)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := k.close(); err != nil {
			t.Fatal(err)
		}
	}
	// About every fifth time that the programs are loaded, also on a slow machine.
	pause := max(5*time.Since(start)/3, time.Millisecond)
	thread, stop, done := unix.Gettid(), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(pause):
				_ = unix.Tgkill(os.Getpid(), thread, unix.SIGURG)
			}
		}
	}()
	defer func() { close(stop); <-done }()
	for i := range 40 {
		k, err := load(o)
		if err != nil {
			t.Fatalf("the %d. time: %.200s", i+1, err)
		}
		if err := k.close(); err != nil {
			t.Fatal(err)
		}
	}
}
