// Package backup pushes each configuration that is saved to git repositories.
package backup

import (
	"cmp"
	"context"
	"crypto/sha1" //nolint:gosec // that is how git names objects
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/supervise"
)

const (
	file       = "axion.conf"
	firstRetry = time.Minute
	lastRetry  = time.Hour
	maxRaces   = 8 // lost against other routers, in a row
)

// Errors that callers may want to tell apart.
var (
	ErrUnknown = errors.New("no such backup")
	ErrForeign = errors.New("the directory has changes that this router did not make")
)

// Destination is a directory in a repository. It belongs to this router alone,
// other routers have theirs next to it.
type Destination struct {
	Name               string
	URL, Branch        string
	Directory          string
	Username, Password string   // for https
	HostKeys           []string // for ssh
	IncludeSecrets     bool
	Instance           string
	Hostname           string
}

// Status describes a destination.
type Status struct {
	Name        string    `json:"name"`
	URL         string    `json:"url"`
	Branch      string    `json:"branch"`
	Directory   string    `json:"directory"`
	Commit      string    `json:"commit,omitempty"` // of git
	Pushed      time.Time `json:"pushed,omitzero"`
	Waiting     int       `json:"waiting"` // commits that are not there yet
	Error       string    `json:"error,omitempty"`
	NextAttempt time.Time `json:"next_attempt,omitzero"`
	// PublicKey must be allowed to write if the repository is used over SSH.
	PublicKey string `json:"public_key,omitempty"`
}

// Manager pushes in the background.
type Manager struct {
	Dir string // for what has been pushed
	Log *slog.Logger
	// History returns the saved commits, newest first, without their configurations,
	// and Read one with it.
	History func() ([]engine.Commit, error)
	Read    func(seq uint64) (engine.Commit, error)
	// Hide returns a configuration without its secrets.
	Hide func(text string) (string, error)
	// Key returns the key of this router for SSH.
	Key func() (ssh.Signer, error)

	transport http.RoundTripper // replaced by tests

	mu      sync.Mutex
	entries map[string]*entry
	wake    chan struct{}
}

type entry struct {
	Destination
	state state
	err   error
	pause time.Duration
	next  time.Time
	adopt bool
}

// state is what survives a restart.
type state struct {
	URL       string    `json:"url"`
	Branch    string    `json:"branch"`
	Directory string    `json:"directory"`
	Seq       uint64    `json:"seq"`  // of the last configuration that was pushed
	Head      string    `json:"head"` // the commit with it
	Tree      string    `json:"tree"` // what git calls the content of the directory
	Pushed    time.Time `json:"pushed"`
}

// Store wraps where configurations are saved. Each new one is pushed.
type Store struct {
	engine.Store
	Saved func()
}

// Append implements engine.Store.
func (s Store) Append(c engine.Commit) error {
	err := s.Store.Append(c)
	if err == nil {
		s.Saved()
	}
	return err
}

func (m *Manager) signal() chan struct{} {
	if m.wake == nil {
		m.wake = make(chan struct{}, 1)
	}
	return m.wake
}

func (m *Manager) poke() {
	select {
	case m.signal() <- struct{}{}:
	default:
	}
}

func (m *Manager) path(name string) string { return filepath.Join(m.Dir, "backup-"+name+".json") }

// Configure replaces the destinations.
func (m *Manager) Configure(l []Destination) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.entries
	m.entries = map[string]*entry{}
	for _, d := range l {
		if o := old[d.Name]; o != nil && reflect.DeepEqual(o.Destination, d) {
			m.entries[d.Name] = o
			continue
		}
		e := &entry{Destination: d}
		b, err := os.ReadFile(m.path(d.Name))
		if err == nil {
			err = json.Unmarshal(b, &e.state)
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			m.Log.Warn("cannot read the state of the backup", "backup", d.Name, "error", err)
		}
		if e.state.URL != d.URL || e.state.Branch != d.Branch || e.state.Directory != d.Directory {
			e.state = state{URL: d.URL, Branch: d.Branch, Directory: d.Directory}
		}
		m.entries[d.Name] = e
	}
	m.poke()
}

// Saved tells that there is a new configuration. It is tried at once, even if
// the last attempt has failed.
func (m *Manager) Saved() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.entries {
		e.next = time.Time{}
	}
	m.poke()
}

// Push tries again without waiting. With adopt, it replaces what somebody else
// has put into the directory; that stays in the history.
func (m *Manager) Push(name string, adopt bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[name]
	if e == nil {
		return fmt.Errorf("%w: %s", ErrUnknown, name)
	}
	e.next, e.pause, e.adopt = time.Time{}, 0, adopt
	m.poke()
	return nil
}

// Status lists the destinations.
func (m *Manager) Status() []Status {
	history, _ := m.History() // damaged ones are reported at boot
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Status{}
	for _, e := range m.entries {
		s := Status{Name: e.Name, URL: e.URL, Branch: e.Branch, Directory: e.Directory, Commit: e.state.Head, Pushed: e.state.Pushed, Waiting: len(e.state.missing(history)), NextAttempt: e.next}
		if e.err != nil {
			s.Error = e.err.Error()
		}
		if u, err := ParseURL(e.URL); err == nil && u.Scheme == "ssh" {
			if key, err := m.Key(); err == nil {
				s.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key.PublicKey())))
			}
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b Status) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// missing returns what is not pushed yet, oldest first. A new destination
// starts with the current configuration, not with old ones.
func (s state) missing(history []engine.Commit) (out []engine.Commit) {
	if len(history) == 0 {
		return nil
	}
	if s.Head == "" || s.Seq > history[0].Seq { // the latter after a loss of the history
		return history[:1]
	}
	for _, c := range history {
		if c.Seq > s.Seq {
			out = append(out, c)
		}
	}
	slices.Reverse(out)
	return out
}

// Run pushes until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	m.mu.Lock()
	wake := m.signal()
	m.mu.Unlock()
	for {
		wait := lastRetry
		m.mu.Lock()
		entries := make([]*entry, 0, len(m.entries))
		for _, e := range m.entries {
			entries = append(entries, e)
		}
		m.mu.Unlock()
		for _, e := range entries {
			m.mu.Lock()
			due := time.Until(e.next)
			m.mu.Unlock()
			if due <= 0 {
				done := supervise.Busy(ctx)
				due = m.attempt(ctx, e)
				done()
			}
			if due > 0 {
				wait = min(wait, due)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-time.After(wait):
		}
	}
}

// attempt returns when to try again, 0 if there is no need.
func (m *Manager) attempt(ctx context.Context, e *entry) time.Duration {
	history, _ := m.History() // damaged commits are reported at boot
	m.mu.Lock()
	from, adopt := e.state, e.adopt
	m.mu.Unlock()
	missing := from.missing(history)
	if len(missing) == 0 {
		// Permission to replace something is for now, and not for a later commit.
		m.mu.Lock()
		e.adopt = false
		m.mu.Unlock()
		return 0
	}
	part := ctx
	ctx, cancel := context.WithTimeout(ctx, pushTimeout)
	defer cancel()
	to, err := m.push(ctx, &e.Destination, from, missing, history, adopt)
	if err == nil {
		err = m.save(e.Name, to)
	}
	if err != nil && part.Err() != nil {
		return 0 // interrupted, which is no failure
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		if e.err == nil || e.err.Error() != err.Error() {
			m.Log.Error("cannot back up the configuration", "backup", e.Name, "error", err)
		}
		e.err = err
		e.pause = min(max(firstRetry, e.pause*2), lastRetry)
		e.next = time.Now().Add(e.pause)
		return e.pause
	}
	e.state, e.err, e.pause, e.next, e.adopt = to, nil, 0, time.Time{}, false
	m.Log.Info("configuration backed up", "backup", e.Name, "commit", to.Head[:12])
	return 0
}

func (m *Manager) save(name string, s state) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return errors.Join(os.MkdirAll(m.Dir, 0o700), engine.WriteFileAtomic(m.path(name), b, 0o600))
}

// push repeats an attempt if another router was faster.
func (m *Manager) push(ctx context.Context, d *Destination, from state, commits, history []engine.Commit, adopt bool) (to state, err error) {
	for n := range maxRaces {
		to, err = m.pushOnce(ctx, d, from, commits, history, adopt)
		if !errors.Is(err, errMoved) {
			return to, err
		}
		select {
		case <-ctx.Done():
			return from, err
		case <-time.After(rand.N(time.Duration(n+1) * 250 * time.Millisecond)): //nolint:gosec // only spreads them
		}
	}
	return from, err
}

func (m *Manager) pushOnce(ctx context.Context, d *Destination, from state, commits, history []engine.Commit, adopt bool) (state, error) {
	s, err := m.open(ctx, d)
	if err != nil {
		return from, err
	}
	defer s.close()
	remote, err := s.head(d.Branch)
	if err != nil {
		return from, err
	}
	var top []dirEntry
	if remote != "" { // otherwise new, or deleted by somebody: start again
		if top, err = s.top(d.Branch, remote); err != nil {
			return from, err
		}
	}
	to := from
	to.Head, to.Pushed = remote, time.Now().UTC()
	if i := slices.IndexFunc(top, func(e dirEntry) bool { return e.name == d.Directory }); i >= 0 && (top[i].mode != modeDir || top[i].id != rawName(from.Tree)) {
		last := (*engine.Commit)(nil)
		if top[i].mode == modeDir {
			last = m.find(d, top[i].id, commits, history)
		}
		switch {
		case last != nil:
			to.Seq, to.Tree = last.Seq, hex.EncodeToString(top[i].id[:])
			commits = to.missing(history)
		case !adopt:
			return from, fmt.Errorf("%w: %s in branch %s. Is there another router with the same host name? To replace what is there: request system backup push %s adopt",
				ErrForeign, d.Directory, d.Branch, d.Name)
		}
	}
	if len(commits) == 0 {
		return to, nil
	}
	var p pack
	for _, c := range commits {
		text, err := m.text(d, c.Seq) // one at a time, they may be large
		if err != nil {
			return from, err
		}
		to.Seq, to.Tree = c.Seq, p.directory(text)
		to.Head = p.commit(revision{
			dir: d.Directory, content: text, author: cmp.Or(clean(c.User), "axion"), host: d.Hostname, time: c.Time,
			message: d.Directory + ": " + cmp.Or(strings.TrimSpace(c.Comment), "Configuration change") + fmt.Sprintf("\n\nCommit %d on %s", c.Seq, d.Hostname),
		}, top, to.Head)
	}
	err = s.update(d.Branch, remote, to.Head, p.bytes())
	if err == nil {
		return to, nil
	}
	// Refused because the branch has moved meanwhile, or for good?
	if again, openErr := m.open(ctx, d); openErr == nil {
		defer again.close()
		if now, headErr := again.head(d.Branch); headErr == nil && now != remote {
			return from, errMoved
		}
	}
	return from, err
}

// find tells which configuration of this router a directory has. First come those
// that wait, as the answer of the server may have got lost, and the oldest one of
// them, so that none is left out. Then all others, newest first: the router may
// have forgotten what it did, such as after the URL was changed.
func (m *Manager) find(d *Destination, id [sha1.Size]byte, waiting, history []engine.Commit) *engine.Commit {
	for _, l := range [][]engine.Commit{waiting, history} {
		for i := range l {
			if text, err := m.text(d, l[i].Seq); err == nil && rawName(new(pack).directory(text)) == id {
				return &l[i]
			}
		}
	}
	return nil
}

// text returns the configuration of a commit as it may be sent.
func (m *Manager) text(d *Destination, seq uint64) (string, error) {
	c, err := m.Read(seq)
	if err != nil || d.IncludeSecrets {
		return c.Config, err
	}
	text, err := m.Hide(c.Config)
	if err != nil {
		return "", fmt.Errorf("commit %d: %w", seq, err) // never send it as it is
	}
	return text, nil
}
