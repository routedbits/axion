package daemon

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/image"
)

type fakeTrial struct {
	fakeSlots
	list      []image.Slot
	rebootErr error
	reason    string
	reboots   int
}

func (f *fakeTrial) Slots() ([]image.Slot, error) { return f.list, nil }
func (f *fakeTrial) GaveUp(reason string) error   { f.reason = reason; return nil }
func (f *fakeTrial) Reboot() error                { f.reboots++; return f.rebootErr }

// TestLeave: only new software leaves, only because of the configuration, and only if the
// previous version can start.
func TestLeave(t *testing.T) {
	a, b := image.Slot{Name: "a", Default: true, Startable: true}, image.Slot{Name: "b", Running: true, Startable: true}
	old, empty, again := a, a, b
	old.Error = "signature of the system image is not valid"
	empty.Error, empty.Startable = "not a system image", false
	again.Next = true
	good := []image.Slot{a, b}
	tests := map[string]struct {
		m      fakeTrial
		kernel string // parameter
		usable error
		want   bool
	}{
		"new, unknown statement":  {m: fakeTrial{list: good}, usable: errors.New("invalid:\nunknown statement"), want: true},
		"new, configuration fine": {m: fakeTrial{list: good}},
		"confirmed":               {m: fakeTrial{list: good, fakeSlots: fakeSlots{confirmed: true}}, usable: errors.New("x")},
		"unknown if confirmed":    {m: fakeTrial{list: good, fakeSlots: fakeSlots{readErr: errors.New("I/O error")}}, usable: errors.New("x")},
		"chosen in the menu":      {m: fakeTrial{list: good}, kernel: "axion.chosen", usable: errors.New("x")},
		"other slot is empty":     {m: fakeTrial{list: []image.Slot{empty, b}}, usable: errors.New("x")},
		"no default":              {m: fakeTrial{list: []image.Slot{{Name: "a"}, {Name: "b", Running: true}}}, usable: errors.New("x")},
		"recovery":                {m: fakeTrial{list: good}, kernel: "axion.recovery", usable: errors.New("x")},
		"GRUB cannot write":       {m: fakeTrial{list: []image.Slot{a, again}}, usable: errors.New("x")},
		"signed with an old key":  {m: fakeTrial{list: []image.Slot{old, b}}, usable: errors.New("invalid:\nunknown statement\nsecond"), want: true},
		"no restart":              {m: fakeTrial{list: good, rebootErr: errors.New("x")}, usable: errors.New("x")},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := leave(&tt.m, func(name string) string { return map[string]string{tt.kernel: "1"}[name] }, func() error { return tt.usable }, slog.New(slog.DiscardHandler))
			if got != tt.want || tt.m.calls != 0 || got && tt.m.reason != unreadable+": invalid: unknown statement" ||
				!got && tt.m.rebootErr == nil && (tt.m.reboots != 0 || tt.m.reason != "") {
				t.Errorf("leave = %v, %+v", got, tt.m)
			}
		})
	}
}

// TestProve: what does not work is left with the reason, unless that would only lead back here.
func TestProve(t *testing.T) {
	a, b := image.Slot{Name: "a", Default: true, Startable: true}, image.Slot{Name: "b", Running: true}
	sick := func(context.Context) error { return errors.New("BIRD does not answer") }
	prove := func(ctx context.Context, m *fakeTrial) bool {
		return prove(ctx, m, sick, 50*time.Millisecond, slog.New(slog.DiscardHandler))
	}
	m := &fakeTrial{list: []image.Slot{a, b}}
	if prove(t.Context(), m) || m.reboots != 1 || m.reason != "it did not work after 0 minutes: BIRD does not answer" {
		t.Errorf("%+v", m)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if m := (&fakeTrial{list: []image.Slot{a, b}}); !prove(ended, m) || m.reboots != 0 || m.reason != "" {
		t.Errorf("the daemon ends: %+v", m)
	}
	b.Next = true
	m = &fakeTrial{list: []image.Slot{a, b}}
	since := time.Now()
	sick = func(context.Context) error {
		if time.Since(since) < 200*time.Millisecond {
			return errors.New("BIRD does not answer")
		}
		return nil
	}
	if !prove(t.Context(), m) || m.reboots != 0 || m.calls != 1 {
		t.Errorf("GRUB cannot write, and it works later: %+v", m)
	}
}
