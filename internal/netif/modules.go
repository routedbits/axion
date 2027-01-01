package netif

import (
	"context"
	"errors"
	"slices"
	"time"

	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/supervise"
)

const (
	// moduleInterval is how old readings of modules may become.
	moduleInterval = time.Minute
	// emptyInterval is for cages without a module, which cost some cards more time than
	// those with one. They are also tried when somebody asks, and when the link changes.
	emptyInterval = 10 * time.Minute
	// moduleRetry is for the first failures, as a module needs a moment after it is
	// plugged in.
	moduleRetry   = 5 * time.Second
	moduleRetries = 3
	// changeInterval limits how often a link that comes and goes causes a reading.
	changeInterval = 30 * time.Second
	// rereadAll is after how many readings also what does not change is read again.
	rereadAll = 30
)

var errModulesUnread = errors.New("the modules of the network cards have not been read yet")

// module is the last reading of the memory of a module.
type module struct {
	layout uint32
	memory []byte
	Pluggable
}

// doubtful tells whether the limits are missing. Some drivers give zeros for what they
// could not read.
func (x *module) doubtful() bool {
	return x.Temperature != nil && x.Temperature.Limits != nil && *x.Temperature.Limits == Limits{}
}

// cage is a card and what is known about its module.
type cage struct {
	// mac and changes differ when a card is replaced, or its link went away and came back,
	// such as with another module.
	mac     string
	changes int

	module *module // nil if there is none
	tried  time.Time
	next   time.Time // zero: only when somebody asks or the link changes
	failed int       // in a row
	same   int       // readings since all of it was read
}

// Pluggables lists the modules of all network cards that have some, or only the one of
// the named interface, as of the last reading.
func (m *Monitor) Pluggables(name string) ([]Pluggable, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	out := []Pluggable{}
	for n, c := range m.cages {
		if name != "" && name != n {
			continue
		}
		if c.module == nil {
			if now.Sub(c.tried) >= moduleInterval {
				signal(m.asked)
			}
			continue
		}
		x := c.module.Pluggable
		x.ReadAt = now.Add(-now.Sub(x.ReadAt)) // right even if the clock was set meanwhile
		out = append(out, x)
	}
	if len(out) == 0 && !m.modulesRead {
		return nil, errModulesUnread
	}
	slices.SortFunc(out, func(a, b Pluggable) int { return compareNames(a.Interface, b.Interface) })
	return out, nil
}

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default: // it is going to look anyway
	}
}

// RunModules reads the modules until the context ends, as some cards take seconds for it.
// Without any, it only waits.
func (m *Monitor) RunModules(ctx context.Context) {
	for asked := false; ; {
		done := supervise.Busy(ctx)
		next := m.readModules(ctx, asked)
		done()
		asked = false
		var due <-chan time.Time
		if !next.IsZero() {
			due = time.After(max(next.Sub(m.now()), time.Second))
		}
		select {
		case <-ctx.Done():
			return
		case <-due:
		case <-m.plugged:
		case <-m.asked:
			asked = true
		}
	}
}

// readModules reads the modules whose time has come, and returns when the next one is due,
// if any.
func (m *Monitor) readModules(ctx context.Context, asked bool) (next time.Time) {
	links, err := m.Backend.Links()
	if err != nil {
		return m.now().Add(moduleRetry)
	}
	old := map[string]bool{}
	m.mu.Lock()
	for name := range m.cages {
		old[name] = true
	}
	m.mu.Unlock()
	for _, l := range links {
		if l.Hardware == nil || ctx.Err() != nil {
			continue
		}
		delete(old, l.Name)
		m.mu.Lock()
		c, known := m.cages[l.Name]
		m.mu.Unlock()
		now := m.now()
		switch {
		case !known || c.mac != l.MAC:
			c = cage{next: now}
		case c.changes != l.CarrierChanges:
			c.next, c.failed, c.same = c.tried.Add(changeInterval), 0, rereadAll // maybe another one
		case asked && c.module == nil && now.Sub(c.tried) >= moduleInterval:
			c.next = now
		}
		c.mac, c.changes = l.MAC, l.CarrierChanges
		if !c.next.IsZero() && !c.next.After(now) {
			c = m.readCage(l.Name, c)
		}
		m.mu.Lock()
		m.cages[l.Name] = c
		m.mu.Unlock()
		if !c.next.IsZero() && (next.IsZero() || c.next.Before(next)) {
			next = c.next
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for name := range old {
		delete(m.cages, name)
	}
	m.modulesRead = true
	return next
}

// readCage reads a module and decides when to do so again.
func (m *Monitor) readCage(name string, c cage) cage {
	known := c.module
	if c.same >= rereadAll || known != nil && known.doubtful() {
		known = nil
	}
	x, err := m.readModule(name, known)
	c.tried = m.now()
	if err == nil {
		x.Interface, x.ReadAt = name, c.tried
		if c.same++; known == nil {
			c.same = 0
		}
		c.module, c.failed, c.next = x, 0, c.tried.Add(moduleInterval)
		return c
	}
	c.module, c.same = nil, 0
	switch c.failed++; {
	case errors.Is(err, unix.EOPNOTSUPP):
		// It has no cage, or is one of the few that say so of an empty one.
		c.next = time.Time{}
	case c.failed <= moduleRetries:
		c.next = c.tried.Add(moduleRetry)
	default:
		c.next = c.tried.Add(emptyInterval)
	}
	return c
}
