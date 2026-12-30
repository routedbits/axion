package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/config"
)

func TestLock(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	// change does everything that a lock is about.
	change := func(lock string) []error {
		return []error{
			f.Edit(lock, func(c *config.Node) error { return c.Set([]string{"a", "x"}) }),
			f.Commit(ctx, CommitOptions{Lock: lock}),
			f.Rollback(lock, 0),
		}
	}
	all := func(name string, errs []error, want string) {
		t.Helper()
		for i, err := range errs {
			if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
				t.Errorf("%s, change %d: %v, want %q", name, i, err, want)
			}
		}
	}
	const lost, locked = "exclusive access to the configuration has ended", "locked by ann (console)"
	all("no lock", change(""), "")
	l, err := f.Lock("ann", "console")
	if err != nil {
		t.Fatal(err)
	}
	all("the holder", change(l.ID), "")
	all("others", change(""), locked)
	all("a wrong lock", change("guess"), lost)
	if _, err := f.Lock("bob", "x"); !errors.As(err, &LockedError{}) {
		t.Errorf("second lock: %v", err)
	}
	f.Unlock("guess")
	if x := f.Locked(); x == nil || x.User != "ann" {
		t.Fatalf("lock: %+v", x)
	}

	if err := f.ClearLock("bob"); err != nil || f.Locked() != nil {
		t.Errorf("clear: %v", err)
	}
	select {
	case <-l.Done:
	default:
		t.Error("the holder is not told")
	}
	all("the former holder", change(l.ID), lost)
	all("everybody after that", change(""), "")
	if err := f.ClearLock("bob"); !errors.Is(err, ErrNoLock) {
		t.Errorf("clear again: %v", err)
	}

	all("an edit", []error{f.Edit("", func(c *config.Node) error { return c.Set([]string{"a", "theirs"}) })}, "")
	if _, err := f.Lock("bob", "x"); !errors.Is(err, ErrChanged) {
		t.Errorf("with changes of others: %v", err)
	}
	if err := f.Commit(ctx, CommitOptions{Confirm: time.Minute}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Lock("bob", "x"); !errors.Is(err, ErrPending) {
		t.Errorf("while a commit waits: %v", err)
	}
	all("confirmation", []error{f.Commit(ctx, CommitOptions{})}, "")
	if l, err = f.Lock("bob", "x"); err != nil {
		t.Fatal(err)
	}
	if err := f.Edit(l.ID, func(c *config.Node) error { return c.Set([]string{"a", "unfinished"}) }); err != nil {
		t.Fatal(err)
	}
	f.Unlock(l.ID)
	if c, _ := f.Candidate(); c.Str("a") == "unfinished" {
		t.Error("changes that were not committed are kept")
	}
	all("after unlocking", change(""), "")
}
