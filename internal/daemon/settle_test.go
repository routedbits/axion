package daemon

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"
)

type fakeSlots struct {
	confirmed  bool
	readErr    error
	confirmErr error
	calls      int
}

func (f *fakeSlots) Confirmed() (bool, error) { return f.confirmed, f.readErr }
func (f *fakeSlots) Confirm() error           { f.calls++; return f.confirmErr }

func TestSettle(t *testing.T) {
	sick := errors.New("BIRD does not answer")
	tests := map[string]struct {
		slots     fakeSlots
		sickFor   int // failing health checks before it recovers
		stay      bool
		confirmed int
	}{
		"already confirmed":      {slots: fakeSlots{confirmed: true}, sickFor: 1000, stay: true},
		"environment unreadable": {slots: fakeSlots{readErr: errors.New("I/O error")}, sickFor: 1000, stay: true},
		"healthy":                {stay: true, confirmed: 1},
		"healthy after a while":  {sickFor: 3, stay: true, confirmed: 1},
		"never healthy":          {sickFor: 1000, stay: false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			checks := 0
			healthy := func(context.Context) error {
				if checks++; checks <= tt.sickFor {
					return sick
				}
				return nil
			}
			got := settle(context.Background(), &tt.slots, healthy, 100*time.Millisecond, slog.New(slog.DiscardHandler))
			if (got == nil) != tt.stay || got != nil && !errors.Is(got, sick) || tt.slots.calls != tt.confirmed {
				t.Errorf("stay=%v with %d confirmations, want %v with %d", got, tt.slots.calls, tt.stay, tt.confirmed)
			}
		})
	}
	s := &fakeSlots{confirmErr: errors.New("read-only")}
	if settle(context.Background(), s, func(context.Context) error { return nil }, 50*time.Millisecond, slog.New(slog.DiscardHandler)) == nil || s.calls < 2 {
		t.Errorf("an image that cannot be confirmed must be left: %d attempts", s.calls)
	}
}
