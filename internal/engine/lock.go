package engine

import (
	"crypto/rand"
	"errors"
	"fmt"
	"time"
)

// Lock keeps everybody but its holder from changing the candidate.
type Lock struct {
	ID    string // that the holder has to show
	User  string
	From  string // where the holder is connected from
	Since time.Time
	// Done is closed when the lock ends, whoever ends it.
	Done chan struct{}
}

// Errors about locks. LockedError tells who has it.
var (
	ErrLockLost = errors.New("your exclusive access to the configuration has ended, because somebody cleared it or the connection was interrupted; leave configuration mode and enter it again")
	ErrPending  = errors.New("a commit waits for its confirmation; confirm it with another commit first, or wait until it is rolled back")
	ErrNoLock   = errors.New("nobody has locked the configuration")
)

// LockedError means that somebody else may change the configuration, and only
// they.
type LockedError struct{ Lock }

func (e LockedError) Error() string {
	return fmt.Sprintf("the configuration is locked by %s (%s) since %s", e.User, e.From, e.Since.UTC().Format("2006-01-02 15:04:05 UTC"))
}

// Lock gives one user the exclusive right to change the candidate and to
// commit. It ends with Unlock or ClearLock.
func (e *Engine) Lock(user, from string) (Lock, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lock != nil {
		return Lock{}, LockedError{*e.lock}
	}
	// Whoever made it could not confirm it any more.
	if e.pending != nil {
		return Lock{}, ErrPending
	}
	e.lock = &Lock{ID: rand.Text(), User: user, From: from, Since: e.Now(), Done: make(chan struct{})}
	e.log.Info("configuration locked", "user", user, "from", from)
	return *e.lock, nil
}

// Unlock ends a lock, if it is still there.
func (e *Engine) Unlock(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lock != nil && e.lock.ID == id {
		e.log.Info("configuration unlocked", "user", e.lock.User)
		e.unlock()
	}
}

// ClearLock ends the lock of somebody else.
func (e *Engine) ClearLock(user string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lock == nil {
		return ErrNoLock
	}
	e.log.Warn("configuration lock cleared", "user", user, "holder", e.lock.User)
	e.unlock()
	return nil
}

func (e *Engine) unlock() {
	close(e.lock.Done)
	e.lock = nil
}

// Locked returns the lock, or nil.
func (e *Engine) Locked() *Lock {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lock == nil {
		return nil
	}
	l := *e.lock
	return &l
}

// allowed tells whether somebody with this lock, or "", may change something.
func (e *Engine) allowed(id string) error {
	switch {
	case e.lock != nil && e.lock.ID == id, e.lock == nil && id == "":
		return nil
	case id != "":
		return ErrLockLost // even if nobody else has it: others may have made changes
	}
	return LockedError{*e.lock}
}
