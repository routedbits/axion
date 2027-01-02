// Package engine implements the configuration life cycle: a shared candidate,
// commit, commit-confirmed, rollback and history.
package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/schema"
)

// Feature is a part of the system that is driven by configuration.
type Feature interface {
	Name() string
	Schema() []*schema.Node
	// Validate reports semantic errors. It must not depend on system state.
	Validate(c *config.Node) []error
	// Check does a dry run against the system.
	Check(ctx context.Context, c *config.Node) error
	// Apply moves the system to the given configuration. It must be idempotent
	// and correct whatever state the system is in.
	Apply(ctx context.Context, c *config.Node) error
}

// Errors that callers may want to tell apart.
var (
	ErrInvalid  = errors.New("configuration is not valid")
	ErrConflict = errors.New("the candidate was changed by someone else")
	ErrNoCommit = errors.New("no such commit")
)

const applyTimeout = 60 * time.Second

// Engine owns the running and the candidate configuration.
type Engine struct {
	features []Feature
	schema   *schema.Node
	store    Store
	log      *slog.Logger

	// Now and After are replaced by tests.
	Now   func() time.Time
	After func(d time.Duration, f func()) (stop func())

	mu        sync.Mutex                  // also held while a commit takes effect
	running   atomic.Pointer[config.Node] // is replaced, never changed, so that reading it does not wait
	candidate *config.Node
	revision  uint64
	pending   *pending
	lock      *Lock // nil if everybody may change the candidate

	unused atomic.Pointer[Unused] // nil if the newest commit was used
}

// Unused describes a commit that could not be used at the start, so that an older one is active.
type Unused struct {
	Time   time.Time `json:"time,omitzero"`        // of the unused one, if it can be read at all
	Active time.Time `json:"active_time,omitzero"` // of the one that is active, missing if there is none
}

// Unused returns nil unless the newest commit could not be used and there is no newer one since.
func (e *Engine) Unused() *Unused { return e.unused.Load() }

// pending is a commit that is rolled back unless it is confirmed.
type pending struct {
	previous *config.Node
	deadline time.Time
	stop     func()
}

// New combines features into an engine with an empty configuration.
func New(store Store, log *slog.Logger, features ...Feature) (*Engine, error) {
	var sets [][]*schema.Node
	for _, f := range features {
		sets = append(sets, f.Schema())
	}
	root, err := schema.Merge(sets...)
	if err != nil {
		return nil, err
	}
	e := &Engine{
		features: features, schema: root, store: store, log: log,
		Now: time.Now,
		After: func(d time.Duration, f func()) func() {
			t := time.AfterFunc(d, f)
			return func() { t.Stop() }
		},
		candidate: config.New(root),
	}
	e.running.Store(config.New(root))
	return e, nil
}

// Boot loads the newest usable commit and applies it. Unlike a commit it
// carries on when a feature fails: a missing interface must not keep the rest
// of the router down. The returned error describes everything that went wrong.
// In recovery an empty configuration is applied; the commits stay available
// for rollback.
func (e *Engine) Boot(ctx context.Context, recovery bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.running.Store(config.New(e.schema))
	commits, err := e.store.List()
	errs := []error{err}
	active := Commit{}
	for _, c := range commits {
		if recovery {
			break
		}
		tree, err := e.usable(c.Seq)
		if err != nil {
			errs = append(errs, fmt.Errorf("commit %d is unusable: %w", c.Seq, err))
			continue
		}
		e.running.Store(tree)
		active = c
		break
	}
	e.unused.Store(nil)
	if newest := e.store.Newest(); !recovery && newest > active.Seq {
		u := &Unused{Active: active.Time}
		if len(commits) > 0 && commits[0].Seq == newest {
			u.Time = commits[0].Time
		}
		e.unused.Store(u)
		used := "none"
		if active.Seq > 0 {
			used = "that of " + active.Time.UTC().Format(time.DateTime) + " UTC"
		}
		e.log.Error("the newest saved configuration cannot be used", "active", used)
	}
	e.resetCandidate(e.running.Load())
	for _, f := range e.features {
		if err := f.Apply(ctx, e.running.Load()); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.Name(), err))
		}
	}
	return errors.Join(errs...)
}

// usable returns the configuration of a commit if this version understands it.
func (e *Engine) usable(seq uint64) (*config.Node, error) {
	c, err := e.store.Read(seq)
	if err != nil {
		return nil, err
	}
	tree := config.New(e.schema)
	if err := tree.ParseText(c.Config); err != nil {
		return nil, err
	}
	return tree, e.validate(tree)
}

// Usable tells whether this version understands the newest saved configuration. It does not count
// damaged files, which no other version could read either.
func (e *Engine) Usable() error {
	commits, _ := e.store.List() // the error is about damaged files
	if len(commits) == 0 {
		return nil
	}
	_, err := e.usable(commits[0].Seq)
	return err
}

// Seed saves a configuration as the first commit, for Boot to apply. It does
// nothing if there are commits already.
func (e *Engine) Seed(text string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	commits, err := e.store.List()
	if err != nil || len(commits) > 0 {
		return err
	}
	tree := config.New(e.schema)
	if err := tree.ParseText(text); err != nil {
		return err
	}
	if err := e.validate(tree); err != nil {
		return err
	}
	return e.persist(tree, CommitOptions{Comment: "startup configuration"})
}

// Reapply applies the active configuration again, after something in the
// system changed. It returns the errors of all features, also of those that have
// nothing to do with the change.
func (e *Engine) Reapply(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, applyTimeout)
	defer cancel()
	return e.revert(ctx, e.running.Load(), nil)
}

// ReapplyFeature does so for a single feature.
func (e *Engine) ReapplyFeature(ctx context.Context, name string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, applyTimeout)
	defer cancel()
	for _, f := range e.features {
		if f.Name() == name {
			return f.Apply(ctx, e.running.Load())
		}
	}
	return fmt.Errorf("there is no feature %q", name)
}

func (e *Engine) resetCandidate(c *config.Node) {
	e.candidate = c.Clone()
	e.revision++
}

// Running returns a copy of the active configuration, during a commit the one from before.
func (e *Engine) Running() *config.Node { return e.running.Load().Clone() }

// Candidate returns a copy of the candidate and its revision.
func (e *Engine) Candidate() (*config.Node, uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.candidate.Clone(), e.revision
}

// Edit changes the candidate. If f fails the candidate stays as it was. lock is
// the ID of the lock that the caller has, or "".
func (e *Engine) Edit(lock string, f func(c *config.Node) error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.allowed(lock); err != nil {
		return err
	}
	c := e.candidate.Clone()
	if err := f(c); err != nil {
		return err
	}
	e.candidate = c
	e.revision++
	return nil
}

// History lists persisted commits, newest first. Index 0 is the running
// configuration unless an unconfirmed commit is active, or this version cannot use it, see Unused. They come without their
// configurations, see At.
func (e *Engine) History() ([]Commit, error) { return e.store.List() }

// At returns the configuration that "rollback n" refers to.
func (e *Engine) At(n int) (*config.Node, error) {
	commits, err := e.store.List()
	if n == 0 && len(commits) == 0 {
		return config.New(e.schema), nil
	}
	if n < 0 || n >= len(commits) {
		return nil, errors.Join(ErrNoCommit, err)
	}
	c, err := e.store.Read(commits[n].Seq)
	if err != nil {
		return nil, err
	}
	tree := config.New(e.schema)
	return tree, tree.ParseText(c.Config)
}

// Rollback loads commit n into the candidate.
func (e *Engine) Rollback(lock string, n int) error {
	tree, err := e.At(n)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.allowed(lock); err != nil {
		return err
	}
	e.resetCandidate(tree)
	return nil
}

func (e *Engine) validate(c *config.Node) error {
	errs := config.Validate(c)
	for _, f := range e.features {
		errs = append(errs, f.Validate(c)...)
	}
	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("%w:\n%w", ErrInvalid, errors.Join(errs...))
}

func (e *Engine) check(ctx context.Context, c *config.Node) error {
	if err := e.validate(c); err != nil {
		return err
	}
	for _, f := range e.features {
		if err := f.Check(ctx, c); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrInvalid, f.Name(), err)
		}
	}
	return nil
}

// Check validates the candidate without activating it.
func (e *Engine) Check(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.check(ctx, e.candidate)
}

// CommitOptions describe a commit.
type CommitOptions struct {
	User    string
	Comment string
	// Confirm rolls the commit back after this time unless another commit
	// follows. Zero commits for good.
	Confirm time.Duration
	// Revision, if not zero, must match the candidate's revision.
	Revision uint64
	// Lock is the ID of the lock that the user has, or "".
	Lock string
}

// Commit activates the candidate. Either all of it takes effect or, as far as
// the system allows, none.
func (e *Engine) Commit(ctx context.Context, o CommitOptions) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.allowed(o.Lock); err != nil {
		return err
	}
	if o.Revision != 0 && o.Revision != e.revision {
		return ErrConflict
	}
	// A client that disconnects must not leave the system half configured.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
	defer cancel()

	next := e.candidate.Clone()
	if err := e.check(ctx, next); err != nil {
		return err
	}
	previous := e.running.Load()
	undo := func(cause error) error {
		// With its own time: that of the commit may be over, which may be the cause.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyTimeout)
		defer cancel()
		return e.revert(ctx, previous, cause)
	}
	if err := e.apply(ctx, next); err != nil {
		return undo(err)
	}
	if o.Confirm == 0 {
		if err := e.persist(next, o); err != nil {
			return undo(fmt.Errorf("cannot save: %w", err))
		}
	}
	e.running.Store(next)
	if e.pending != nil {
		e.pending.stop()
		previous = e.pending.previous
		e.pending = nil
	}
	if o.Confirm > 0 {
		p := &pending{previous: previous, deadline: e.Now().Add(o.Confirm)}
		e.pending = p
		p.stop = e.After(o.Confirm, func() { e.expire(p) })
	}
	e.log.Info("commit", "user", o.User, "comment", o.Comment, "confirm", o.Confirm.String())
	return nil
}

func (e *Engine) apply(ctx context.Context, c *config.Node) error {
	for _, f := range e.features {
		if err := f.Apply(ctx, c); err != nil {
			return fmt.Errorf("%s: %w", f.Name(), err)
		}
	}
	return nil
}

// revert restores a configuration after a failed commit. Every feature gets
// its chance, even if another one fails.
func (e *Engine) revert(ctx context.Context, c *config.Node, cause error) error {
	errs := []error{cause}
	for _, f := range e.features {
		if err := f.Apply(ctx, c); err != nil {
			errs = append(errs, fmt.Errorf("while restoring the configuration: %s: %w", f.Name(), err))
		}
	}
	return errors.Join(errs...)
}

func (e *Engine) persist(c *config.Node, o CommitOptions) error {
	commits, err := e.store.List()
	if err != nil {
		e.log.Warn("commit history is damaged", "error", err)
	}
	text := config.Text(c, config.Options{})
	var seq uint64
	if len(commits) > 0 {
		seq = commits[0].Seq
		if o.Comment == "" && seq == e.store.Newest() { // else the damaged one would stay the newest
			if last, err := e.store.Read(seq); err == nil && last.Config == text {
				return nil // nothing new to remember
			}
		}
	}
	seq = max(seq, e.store.Newest()) // a damaged file stays, and must not seem to be newer
	if err := e.store.Append(Commit{Seq: seq + 1, Time: e.Now().UTC(), User: o.User, Comment: o.Comment, Config: text}); err != nil {
		return err
	}
	e.unused.Store(nil)
	return nil
}

func (e *Engine) expire(p *pending) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pending != p {
		return // confirmed while the timer fired
	}
	e.pending = nil
	ctx, cancel := context.WithTimeout(context.Background(), applyTimeout)
	defer cancel()
	err := e.revert(ctx, p.previous, nil)
	e.running.Store(p.previous)
	e.resetCandidate(p.previous)
	e.log.Warn("commit was not confirmed, rolled back", "error", err)
}

// Busy tells whether a commit is under way or waits for its confirmation, so that a
// restart would interrupt it. It never waits.
func (e *Engine) Busy() bool {
	if !e.mu.TryLock() {
		return true
	}
	defer e.mu.Unlock()
	return e.pending != nil
}

// PendingUntil returns when an unconfirmed commit will be rolled back, or the
// zero time.
func (e *Engine) PendingUntil() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pending == nil {
		return time.Time{}
	}
	return e.pending.deadline
}

// Parse builds a tree from text in the given format ("text", "set" or "json").
func Parse(into *config.Node, format, in string) error {
	switch strings.ToLower(format) {
	case "", "text":
		return into.ParseText(in)
	case "set":
		return into.ParseSet(in)
	case "json":
		return into.ParseJSON([]byte(in))
	}
	return fmt.Errorf("unknown format %q", format)
}
