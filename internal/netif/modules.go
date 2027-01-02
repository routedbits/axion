package netif

import (
	"context"
	"errors"
	"maps"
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
	// refreshInterval limits how often a module is read because somebody wants to know
	// now.
	refreshInterval = time.Second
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

// doubtful tells whether limits are missing. Some drivers give zeros for what they could
// not read, and all limits of a reading are the same then.
func (x *module) doubtful() bool {
	readings := []*Reading{x.Temperature, x.Voltage}
	if len(x.Lanes) > 0 {
		l := &x.Lanes[0]
		readings = append(readings, &l.Bias, &l.TxPower, &l.RxPower)
	}
	return slices.ContainsFunc(readings, func(r *Reading) bool {
		if r == nil || r.Limits == nil {
			return false
		}
		l := *r.Limits
		return l == Limits{l.LowAlarm, l.LowAlarm, l.LowAlarm, l.LowAlarm}
	})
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
	doubts int       // in a row
	wanted bool      // somebody asks for it
	none   bool      // the driver says that it has no cage
}

// Pluggables lists the modules of all network cards that have some, or only the one of
// the named interface, as of the last reading. If somebody looks, and not only collects
// metrics, empty cages are tried again. That holds up some cards, so not too often.
func (m *Monitor) Pluggables(name string, looks bool) ([]Pluggable, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	out := []Pluggable{}
	for n, c := range m.cages {
		if name != "" && name != n {
			continue
		}
		if c.module == nil {
			if (looks || c.none) && now.Sub(c.tried) >= moduleInterval {
				c.wanted = true
				m.cages[n] = c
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

// refresh asks RunModules to read now, one module or all of them.
type refresh struct {
	name string // empty for all
	done chan struct{}
}

// Refresh reads the module of the named interface now, or those of all interfaces, and
// returns when Pluggables has the result. Empty cages are tried too. What was just read
// is not read again.
func (m *Monitor) Refresh(ctx context.Context, name string) error {
	r := refresh{name, make(chan struct{})}
	select {
	case m.fresh <- r:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-r.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// refreshModules is for Refresh. It runs where the other readings do, so that there are
// never two of one module.
func (m *Monitor) refreshModules(ctx context.Context, name string) {
	m.mu.Lock()
	names := slices.Collect(maps.Keys(m.cages))
	m.mu.Unlock()
	slices.SortFunc(names, compareNames)
	for _, n := range names {
		if name != "" && name != n || ctx.Err() != nil {
			continue
		}
		m.mu.Lock()
		c := m.cages[n]
		m.mu.Unlock()
		if m.now().Sub(c.tried) < refreshInterval {
			continue
		}
		c = m.readCage(n, c)
		m.mu.Lock()
		m.cages[n] = c
		m.mu.Unlock()
	}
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
	for {
		done := supervise.Busy(ctx)
		next := m.readModules(ctx)
		done()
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
		case r := <-m.fresh:
			done := supervise.Busy(ctx)
			m.refreshModules(ctx, r.name)
			done()
			close(r.done)
		}
	}
}

// readModules reads the modules whose time has come, and returns when the next one is due,
// if any.
func (m *Monitor) readModules(ctx context.Context) (next time.Time) {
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
		case c.wanted:
			c.next = now
		}
		c.mac, c.changes, c.wanted = l.MAC, l.CarrierChanges, false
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
	if c.same >= rereadAll || known != nil && c.doubts > 0 && c.doubts <= moduleRetries {
		known = nil
	}
	x, err := m.readModule(name, known)
	c.tried = m.now()
	if err == nil {
		x.Interface, x.ReadAt = name, c.tried
		if c.same++; known == nil {
			c.same = 0
		}
		c.module, c.failed, c.none, c.next = x, 0, false, c.tried.Add(moduleInterval)
		if c.doubts++; !x.doubtful() {
			c.doubts = 0 // else some have no limits at all, and it is no use to go on
		}
		return c
	}
	c.module, c.same, c.doubts, c.none = nil, 0, 0, errors.Is(err, unix.EOPNOTSUPP)
	switch c.failed++; {
	case c.none:
		// It has no cage, or is one of the few that say so of an empty one.
		c.next = time.Time{}
	case c.failed <= moduleRetries:
		c.next = c.tried.Add(moduleRetry)
	default:
		c.next = c.tried.Add(emptyInterval)
	}
	return c
}
