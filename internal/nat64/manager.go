package nat64

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/supervise"
)

// System is the process that has root, see Programs.
type System interface {
	StartNAT64(o Options) error
	StopNAT64() error
	ForgetNAT64(idle time.Duration) (Status, error)
	NAT64Clients() ([]Client, error)
}

// Manager runs the translation and looks after its clients. It does nothing unless it is
// configured.
type Manager struct {
	System System
	Log    *slog.Logger
	Proc   string // /proc

	mu      sync.Mutex
	on      bool
	off     bool   // known to be stopped. An earlier daemon may have left it running
	status  Status // as of the last round
	changed chan struct{}
	warned  map[string]bool
}

const (
	round = time.Minute
)

// Configure starts the translation between the interfaces, which must exist, or stops it
// without options.
func (m *Manager) Configure(o *Options) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if o == nil {
		if m.off {
			return nil
		}
		if err := m.System.StopNAT64(); err != nil {
			return err
		}
		m.on, m.off, m.status = false, true, Status{}
	} else {
		m.off = false
		if err := m.System.StartNAT64(*o); err != nil {
			return err
		}
		m.on, m.status.Limit, m.status.Share = true, o.Clients, o.Share
	}
	select {
	case m.wake() <- struct{}{}:
	default:
	}
	return nil
}

// wake must be called with the lock.
func (m *Manager) wake() chan struct{} {
	if m.changed == nil {
		m.changed = make(chan struct{}, 1)
	}
	return m.changed
}

// Run forgets silent clients and announces limits before they are reached, until the
// context ends.
func (m *Manager) Run(ctx context.Context) {
	m.mu.Lock()
	changed := m.wake()
	m.mu.Unlock()
	for {
		var next <-chan time.Time
		done := supervise.Busy(ctx)
		if m.look() {
			next = time.After(round)
		}
		done()
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-next:
		}
	}
}

// look does one round, and tells whether there is anything to look after.
func (m *Manager) look() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.on {
		m.warned = nil
		return false
	}
	idle := Idle
	if Almost(m.status.Clients, m.status.Limit) {
		idle = Patience
	}
	s, err := m.System.ForgetNAT64(idle)
	if err != nil {
		m.Log.Error("cannot look after the clients of NAT64", "error", err)
		return true
	}
	m.status = s
	m.announce("clients", "NAT64 has almost as many clients as it may", s.Clients, s.Limit)
	if s.Share < s.Limit {
		m.announce("network_clients", "a network has almost as many clients of NAT64 as it may", s.Largest, s.Share)
	}
	m.announce("connections", "the table of connections is almost full, and NAT64 needs it", m.number("nf_conntrack_count"), m.number("nf_conntrack_max"))
	return true
}

// announce says it once, until there is room again.
func (m *Manager) announce(what, message string, n, limit int) {
	if m.warned == nil {
		m.warned = map[string]bool{}
	}
	now := Almost(n, limit)
	if now && !m.warned[what] {
		m.Log.Warn(message, what, n, "limit", limit)
	}
	m.warned[what] = now
}

// number reads a value of connection tracking, 0 if it is not known.
func (m *Manager) number(name string) int {
	b, _ := os.ReadFile(filepath.Join(m.Proc, "sys/net/netfilter", name))
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// Status returns the state as of the last round, which costs nothing. It is false if NAT64 is
// not configured.
func (m *Manager) Status() (Status, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status, m.on
}

// Now returns the state of this moment.
func (m *Manager) Now() (Status, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.on {
		return Status{}, false, nil
	}
	s, err := m.System.ForgetNAT64(Idle)
	if err != nil {
		return s, true, fmt.Errorf("NAT64: %w", err)
	}
	m.status = s
	return s, true, nil
}

// Clients lists the clients, without any if NAT64 is not configured.
func (m *Manager) Clients() ([]Client, error) {
	if _, on := m.Status(); !on {
		return []Client{}, nil
	}
	return m.System.NAT64Clients()
}
