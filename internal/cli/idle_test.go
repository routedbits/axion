package cli

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/client"
)

const shortMinute = 400 * time.Millisecond

// idler is a terminal of a user who has logged in where sessions end without keys.
func idler(t *testing.T, minutes string) (term *console, admin *Shell, user *client.Client) {
	t.Helper()
	c, _ := socket(t)
	admin = &Shell{Client: c, Out: &strings.Builder{}, Confirm: func(string) bool { return true }}
	do(t, admin, "configure", "set system login user jo class super-user", `set system login user jo authentication plain-text-password "correct horse"`, "commit")
	own := *c
	if _, err := own.Login(context.Background(), "jo", "correct horse"); err != nil {
		t.Fatal(err)
	}
	admin.Client.SetToken("")
	if _, err := admin.Client.Login(context.Background(), "jo", "correct horse"); err != nil {
		t.Fatal(err)
	}
	if minutes != "" {
		do(t, admin, "set system login idle-timeout "+minutes, "commit")
	}
	term = newConsole()
	term.columns = 120
	return term, admin, &own
}

func do(t *testing.T, s *Shell, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if err := s.Run(context.Background(), l); err != nil {
			t.Fatalf("%s: %v", l, err)
		}
	}
}

// TestIdle: whoever does not press a key is logged out, wherever they are.
func TestIdle(t *testing.T) {
	for name, tc := range map[string]struct {
		keys, shows, warning string
	}{
		"prompt":        {"", "@", "you will be logged out"},
		"half a line":   {"show sys", "show sys", "you will be logged out"},
		"display":       {"monitor interfaces\r", "q quit", "you will be logged out"},
		"until stopped": {"monitor log\r", "monitor log", "you will be logged out"},
		"typed ahead":   {"monitor log\rmonitor log\rconfigure\rset system host-name late\r", "monitor log", "you will be logged out"},
		"lock":          {"configure exclusive\rset system host-name late\r", "host-name late", "are discarded"},
	} {
		t.Run(name, func(t *testing.T) {
			term, admin, user := idler(t, "3")
			done := make(chan error, 1)
			go func() { done <- interact(context.Background(), user, term, nil, shortMinute) }()
			term.waitFor(t, "@")
			// Keys keep the session for longer than the limit.
			for range 4 {
				time.Sleep(shortMinute)
				term.press(t, "x\x7f")
			}
			term.press(t, tc.keys)
			term.waitFor(t, tc.shows)
			term.waitFor(t, tc.warning)
			if err := within(t, done); !errors.Is(err, errIdle) {
				t.Errorf("%v, want %v", err, errIdle)
			}
			do(t, admin, "run show system configuration-lock")
			var b strings.Builder
			admin.Out = &b
			if do(t, admin, "show", "run show system configuration-lock"); strings.Contains(b.String(), "late") || !strings.Contains(b.String(), "Nobody") {
				t.Errorf("left behind: %s", b.String())
			}
		})
	}
}

// TestIdleChanges: the limit is for sessions that are open, and never without a warning.
func TestIdleChanges(t *testing.T) {
	term, admin, user := idler(t, "")
	done := make(chan error, 1)
	go func() { done <- interact(context.Background(), user, term, nil, shortMinute) }()
	term.waitFor(t, "@")
	time.Sleep(3 * shortMinute)
	do(t, admin, "set system login idle-timeout 1", "commit")
	term.waitFor(t, "you will be logged out")
	do(t, admin, "delete system login idle-timeout", "commit")
	select {
	case err := <-done:
		// The warning is short here, so the change may come too late.
		if !errors.Is(err, errIdle) {
			t.Error(err)
		}
		return
	case <-time.After(3 * shortMinute):
	}
	term.press(t, "exit\r")
	if err := within(t, done); err != nil {
		t.Error(err)
	}
}

// TestIdleWaits: a command that ends by itself is not interrupted, however long it takes.
func TestIdleWaits(t *testing.T) {
	k := &keys{leaving: "soon"}
	k.changed.L = &k.mu
	interrupted := false
	k.during(func() { interrupted = true })
	k.used = time.Now().Add(-time.Hour)
	if d := k.idle(); d > time.Minute {
		t.Errorf("idle for %v while a command runs", d)
	}
	k.leaving = "soon"
	if k.expire() || interrupted {
		t.Error("a command was interrupted")
	}
	k.endless = true
	k.used = time.Now().Add(-time.Hour)
	if d := k.idle(); d < time.Hour {
		t.Errorf("idle for %v while a command waits for Ctrl-C", d)
	}
	if !k.expire() || !interrupted {
		t.Error("goes on without a user")
	}
	interrupted = false
	if k.during(func() { interrupted = true }); !interrupted {
		t.Error("a command begins after the end")
	}
}

// TestIdleCommand: a single command with a terminal.
func TestIdleCommand(t *testing.T) {
	term, _, user := idler(t, "3")
	if err := Command(context.Background(), user, term, "show system | match a", nil); err != nil {
		t.Error(err)
	}
}
