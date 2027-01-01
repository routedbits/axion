package netif

import (
	"context"
	"errors"
	"slices"
	"time"

	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/supervise"
)

// moduleInterval is how old readings of modules may become.
const moduleInterval = time.Minute

var errModulesUnread = errors.New("the modules of the network cards have not been read yet")

// module is the last reading of the memory of a module.
type module struct {
	layout uint32
	memory []byte
	Pluggable
}

// plug changes when a card is replaced, or its link went away and came back, such as with
// another module.
type plug struct {
	mac     string
	changes int
}

// modules are read in the background, as some cards take seconds for it.
type modules struct {
	known map[string]*module // by interface; nil before the first reading
	plugs map[string]plug    // at the last reading
	// never are the cards without modules. They are only asked again if their plug changes.
	never map[string]bool
}

// Pluggables lists the modules of all network cards that have some, or only the one of
// the named interface, as of the last reading.
func (m *Monitor) Pluggables(name string) ([]Pluggable, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.modules.known == nil {
		return nil, errModulesUnread
	}
	out := []Pluggable{}
	for n, x := range m.modules.known {
		if name == "" || name == n {
			out = append(out, x.Pluggable)
		}
	}
	slices.SortFunc(out, func(a, b Pluggable) int { return compareNames(a.Interface, b.Interface) })
	return out, nil
}

// RunModules reads the modules until the context ends: all of them at intervals, and one
// at once if its link changes. Without any, it only waits.
func (m *Monitor) RunModules(ctx context.Context) {
	var tick <-chan time.Time
	for all := true; ; {
		if all {
			tick = time.After(moduleInterval)
		}
		done := supervise.Busy(ctx)
		again := m.readModules(ctx, all)
		done()
		next := tick
		if !again {
			next = nil
		}
		select {
		case <-ctx.Done():
			return
		case <-next:
			all = true
		case <-m.plugged:
			all = !again // nothing was waiting, so the time has to start
		}
	}
}

// readModules reads the modules of all cards, or of those with changes. It tells whether
// there is something to read again later.
func (m *Monitor) readModules(ctx context.Context, all bool) (again bool) {
	links, err := m.Backend.Links()
	if err != nil {
		return true
	}
	m.mu.Lock()
	old := m.modules
	m.mu.Unlock()
	now := modules{map[string]*module{}, map[string]plug{}, map[string]bool{}}
	for _, l := range links {
		if l.Hardware == nil {
			continue
		}
		p := plug{l.MAC, l.CarrierChanges}
		known, before := old.known[l.Name], old.plugs[l.Name]
		same := old.known != nil && p == before
		now.plugs[l.Name] = p
		switch {
		case same && old.never[l.Name]:
			now.never[l.Name] = true
			continue
		case same && !all:
			if known != nil {
				now.known[l.Name] = known
			}
			again = true
			continue
		case !same:
			known = nil // maybe another one: read all of it
		}
		if ctx.Err() != nil {
			return true
		}
		x, err := m.readModule(l.Name, known)
		if errors.Is(err, unix.EOPNOTSUPP) {
			now.never[l.Name] = true
			continue
		}
		again = true // also if the cage is empty
		if err != nil {
			continue
		}
		x.Interface, x.ReadAt = l.Name, m.now()
		now.known[l.Name] = x
	}
	m.mu.Lock()
	m.modules = now
	m.mu.Unlock()
	return again
}
