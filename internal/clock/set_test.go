package clock

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSetByHand(t *testing.T) {
	s := newServer(t, 20*time.Millisecond)
	c, w, names := newClient(s)
	c.Configure(names, "mgmt")
	ask := func() error { _, err := c.round(context.Background(), names, "mgmt", minPoll); return err }
	if err := ask(); err != nil {
		t.Fatal(err)
	}
	want := time.Now().Add(-48 * time.Hour)
	if err := c.Set(want); err != nil || len(w.steps) != 1 || !near(w.steps[0], -48*time.Hour) || !w.saved.Equal(want) {
		t.Fatalf("set by %v, saved %v, %v", w.steps, w.saved, err)
	}
	if c.Status().Synchronized {
		t.Error("still synchronized")
	}
	// The servers correct it at once, although the difference is large.
	s.mu.Lock()
	s.ahead = 48 * time.Hour
	s.mu.Unlock()
	if err := ask(); err != nil || len(w.steps) != 2 || !c.Status().Synchronized {
		t.Errorf("set by %v, %v", w.steps, err)
	}

	c.Unavailable = "not here"
	if err := c.Set(want); err == nil || len(w.steps) != 2 {
		t.Errorf("set although it is not possible: %v", err)
	}
}

func TestParse(t *testing.T) {
	want := time.Date(2026, 12, 30, 14, 5, 0, 0, time.UTC)
	for _, s := range []string{"2026-12-30 14:05:00", "2026-12-30 14:05", "2026-12-30T14:05", "2026-12-30T14:05:00Z", "2026-12-30T15:05:00+01:00"} {
		if got, err := Parse(s); err != nil || !got.Equal(want) {
			t.Errorf("%s: %v, %v", s, got, err)
		}
	}
	for _, s := range []string{"", "14:05", "2026-13-01 00:00", "1970-01-01 00:00", "2100-01-01 00:00", "30.12.2026 14:05"} {
		if _, err := Parse(s); !errors.Is(err, ErrTime) {
			t.Errorf("%s: %v", s, err)
		}
	}
}
