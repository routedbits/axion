package cli

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/client"
)

// TestLogoutOthers: whoever is logged out leaves at once, whatever they are doing.
func TestLogoutOthers(t *testing.T) {
	for name, tc := range map[string]struct{ keys, shows string }{
		"prompt":  {"", "@"},
		"display": {"monitor interfaces\r", "q quit"},
		"command": {"monitor log\r", "monitor log"},
		"lock":    {"configure exclusive\rset system host-name late\r", "host-name late"},
	} {
		t.Run(name, func(t *testing.T) {
			term, admin, user := idler(t, "")
			done := make(chan error, 1)
			go func() { done <- interact(context.Background(), user, term, nil, shortMinute) }()
			term.waitFor(t, "@")
			term.press(t, tc.keys)
			term.waitFor(t, tc.shows)
			var b strings.Builder
			admin.Out = &b
			do(t, admin, "run request system logout user jo")
			if err := within(t, done); !client.IsUnauthorized(err) || !strings.Contains(err.Error(), "logged out by jo") {
				t.Errorf("the end: %v", err)
			}
			do(t, admin, "show", "run show system configuration-lock", "run show users")
			if s := b.String(); !strings.Contains(s, "Logins ended: 1") || strings.Contains(s, "late") || !strings.Contains(s, "Nobody") {
				t.Errorf("left behind: %s", s)
			}
			if err := admin.Run(context.Background(), "run request system logout session x"); err == nil || !strings.Contains(err.Error(), "not the ID of a login") {
				t.Error(err)
			}
		})
	}
}

// TestLogoutDuringCommand: a single command tells why it has ended, too.
func TestLogoutDuringCommand(t *testing.T) {
	for line, shows := range map[string]string{"monitor log": "three", "monitor interfaces": "q quit"} {
		t.Run(line, func(t *testing.T) {
			term, admin, user := idler(t, "")
			done := make(chan error, 1)
			go func() { done <- Command(context.Background(), user, term, line, nil) }()
			term.waitFor(t, shows)
			do(t, admin, "run request system logout user jo")
			if err := within(t, done); err == nil || !strings.Contains(err.Error(), "logged out by jo") {
				t.Errorf("the end: %v", err)
			}
		})
	}
}

// TestBecause: why a commit has failed is not lost when the login ends meanwhile.
func TestBecause(t *testing.T) {
	failed := &client.Error{Status: 400, Message: "no such interface"}
	if err := Because(failed, auth401); !client.IsUnauthorized(err) || !strings.Contains(err.Error(), "no such interface") || !strings.Contains(err.Error(), "logged out by jo") {
		t.Error(err)
	}
	if err := Because(io.ErrUnexpectedEOF, auth401); !errors.Is(err, auth401) || errors.Is(err, io.ErrUnexpectedEOF) {
		t.Error(err)
	}
	if err := Because(failed, nil); !errors.Is(err, failed) || client.IsUnauthorized(err) {
		t.Error(err)
	}
}

// TestEndWaits: a command whose result matters is not cut off.
func TestEndWaits(t *testing.T) {
	k := &keys{}
	k.changed.L = &k.mu
	interrupted := false
	k.during(func() { interrupted = true })
	k.end(auth401)
	if interrupted || k.ended() == nil {
		t.Errorf("interrupted: %v, the end: %v", interrupted, k.ended())
	}
	k.during(nil)
}

var auth401 = &client.Error{Status: 401, Message: "logged out by jo"}
