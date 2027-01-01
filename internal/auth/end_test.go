package auth

import (
	"errors"
	"testing"
	"time"
)

func closed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func TestEnd(t *testing.T) {
	a, _ := setup(t)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a.Now = func() time.Time { return now }
	c, _, err := a.Verify("@", Attempt{User: "jo"}, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	mine, other, idle := a.Join("jo", "192.0.2.1"), a.Join("jo", "192.0.2.2"), a.Join("jo", "192.0.2.3")
	own := a.OpenOver(mine, "jo", c, Origin{})                // 1
	beside := a.OpenOver(mine, "jo", c, Origin{})             // 2
	first := a.OpenOver(other, "jo", c, Origin{Service: SSH}) // 3
	second := a.OpenOver(other, "jo", c, Origin{})            // 4
	console := a.Open("jo", c, Origin{Service: Console})      // 5
	admin := a.Open("admin", Credential{}, Origin{})          // 6

	for id, want := range map[uint64]error{1: ErrOwn, 2: ErrOwn, 99: ErrNoLogin} {
		if _, err := a.End(own, "jo", id, ""); !errors.Is(err, want) {
			t.Errorf("login %d: %v, want %v", id, err, want)
		}
	}
	if _, err := a.End(own, "jo", 0, "kim"); !errors.Is(err, ErrNoLogin) {
		t.Errorf("a user who is not there: %v", err)
	}
	// The connection of one login ends, and with it the other one on it.
	gone := a.Gone(second)
	if l, err := a.End(own, "jo", 3, ""); err != nil || len(l) != 2 || !closed(other.Gone()) || !closed(gone) || closed(mine.Gone()) || closed(idle.Gone()) {
		t.Errorf("one login: %+v, %v", l, err)
	}
	var ended EndedError
	if _, err := a.Token(first); !errors.As(err, &ended) || ended.Error() != "logged out by jo" {
		t.Errorf("the user is told %v", err)
	}
	// Nor does a session that was about to open over it.
	if _, err := a.Token(a.OpenOver(other, "jo", c, Origin{Service: SSH})); !errors.As(err, &ended) {
		t.Errorf("a session after the end: %v", err)
	}
	// All of a user, also connections without a session, but not the own one.
	if l, err := a.End(own, "jo", 0, "jo"); err != nil || len(l) != 2 || l[1].ID != 0 || l[1].From != "192.0.2.3" || !closed(idle.Gone()) || closed(mine.Gone()) {
		t.Errorf("all logins: %+v, %v", l, err)
	}
	for name, token := range map[string]string{"own": own, "beside": beside} {
		if _, err := a.Token(token); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if a.Gone(admin) == nil || a.Gone(console) != nil || a.Gone("axt_ci") != nil {
		t.Error("the wrong logins are left")
	}
	// The reason is not kept for ever.
	now = now.Add(memory + 1)
	if _, err := a.End(own, "jo", 6, ""); err != nil || len(a.ended) != 1 {
		t.Errorf("%d reasons, %v", len(a.ended), err)
	}
	// API tokens have no login of their own.
	if l, err := a.End("axt_ci", "token:ci", 0, "jo"); err != nil || len(l) != 2 || !closed(mine.Gone()) {
		t.Errorf("by a program: %+v, %v", l, err)
	}
	a.Leave(mine)
	a.Leave(other)
	a.Leave(idle)
	if len(a.links) != 0 || len(a.sessions) != 0 {
		t.Errorf("%d connections and %d sessions are left", len(a.links), len(a.sessions))
	}
}
