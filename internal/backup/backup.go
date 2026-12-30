// Package backup pushes each configuration that is saved to git repositories.
package backup

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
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
)

const (
	file       = "axion.conf"
	firstRetry = time.Minute
	lastRetry  = time.Hour
)

// Errors that callers may want to tell apart.
var (
	ErrUnknown = errors.New("no such backup")
	ErrForeign = errors.New("the branch has commits that this router did not make")
)

// Destination is a branch of a repository. It belongs to this router alone.
type Destination struct {
	Name               string
	URL, Branch        string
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
	// History returns the saved configurations, newest first.
	History func() ([]engine.Commit, error)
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
	URL    string    `json:"url"`
	Branch string    `json:"branch"`
	Seq    uint64    `json:"seq"` // of the last configuration that was pushed
	Head   string    `json:"head"`
	Pushed time.Time `json:"pushed"`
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
		if e.state.URL != d.URL || e.state.Branch != d.Branch {
			e.state = state{URL: d.URL, Branch: d.Branch}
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

// Push tries again without waiting. With adopt, the branch may have commits of
// somebody else; they stay in its history.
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
		s := Status{Name: e.Name, URL: e.URL, Branch: e.Branch, Commit: e.state.Head, Pushed: e.state.Pushed, Waiting: len(e.state.missing(history)), NextAttempt: e.next}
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
				due = m.attempt(ctx, e)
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
		return 0
	}
	ctx, cancel := context.WithTimeout(ctx, pushTimeout)
	defer cancel()
	to, err := m.push(ctx, &e.Destination, from, missing, adopt)
	if err == nil {
		err = m.save(e.Name, to)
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

func (m *Manager) push(ctx context.Context, d *Destination, from state, commits []engine.Commit, adopt bool) (state, error) {
	s, err := m.open(ctx, d)
	if err != nil {
		return from, err
	}
	defer s.close()
	remote, err := s.head(d.Branch)
	if err != nil {
		return from, err
	}
	parent := from.Head
	if remote == "" {
		parent = "" // new, or deleted by somebody: start again
	}
	to, objects, arrived, err := m.build(d, parent, remote, commits)
	if err != nil {
		return from, err
	}
	if remote != parent && !arrived {
		if !adopt {
			return from, fmt.Errorf("%w: %s. Use another branch, or: request system backup push %s adopt", ErrForeign, d.Branch, d.Name)
		}
		if to, objects, _, err = m.build(d, remote, remote, commits); err != nil {
			return from, err
		}
	}
	if to.Head == remote {
		return to, nil // the answer got lost last time
	}
	return to, s.update(d.Branch, remote, to.Head, objects)
}

// build makes a git commit for each configuration. arrived tells that the
// server has one of them already.
func (m *Manager) build(d *Destination, parent, remote string, commits []engine.Commit) (to state, objects []byte, arrived bool, err error) {
	var p pack
	to = state{URL: d.URL, Branch: d.Branch, Head: parent, Pushed: time.Now().UTC()}
	for _, c := range commits {
		text := c.Config
		if !d.IncludeSecrets {
			// Never send it as it is if this fails.
			if text, err = m.Hide(text); err != nil {
				return to, nil, false, fmt.Errorf("commit %d: %w", c.Seq, err)
			}
		}
		to.Head = p.commit(revision{
			file: file, content: text, author: cmp.Or(clean(c.User), "axion"), host: d.Hostname, time: c.Time,
			message: cmp.Or(strings.TrimSpace(c.Comment), "Configuration change") + fmt.Sprintf("\n\nCommit %d on %s", c.Seq, d.Hostname),
		}, to.Head)
		to.Seq = c.Seq
		arrived = arrived || to.Head == remote
	}
	return to, p.bytes(), arrived, nil
}
