package sshd

import (
	"context"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/auth"
)

// TestEnd: a client whose login was ended cannot open another session over the
// same connection, and loses it even if nothing ends the one that runs.
func TestEnd(t *testing.T) {
	running := make(chan struct{})
	r := start(t, func(ctx context.Context, s *Session) error {
		s.Link.Gone() // is there
		running <- struct{}{}
		<-ctx.Done()
		return nil
	})
	r.Farewell = 300 * time.Millisecond
	c := r.must(nil)
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start("wait"); err != nil {
		t.Fatal(err)
	}
	<-running
	before, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Auth.End("", "admin", 0, "jo"); err != nil {
		t.Fatal(err)
	}
	if err := before.Start("wait"); err == nil {
		t.Error("a command was started in a session that was open before")
	}
	if _, err := c.NewSession(); err == nil {
		t.Error("another session was opened")
	}
	ended := make(chan error, 1)
	go func() { ended <- c.Wait() }()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("the connection is still there")
	}
	_ = r.must(nil)                                                          // logging in again is possible
	if _, err := r.Auth.End("", "admin", 0, "kim"); err != auth.ErrNoLogin { //nolint:errorlint // as it is
		t.Error(err)
	}
}
