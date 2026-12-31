// Package names looks up the addresses of servers for programs that should not
// do it themselves: BIRD stands still while it waits for a DNS server, and does
// not know about the routing instance for management.
package names

import (
	"context"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/supervise"
)

const (
	refresh = 5 * time.Minute
	retry   = 10 * time.Second
	timeout = 15 * time.Second
)

// Cache knows the addresses of some names.
type Cache struct {
	// Lookup asks for the addresses of a name.
	Lookup func(ctx context.Context, network, name string) ([]netip.Addr, error)
	// Changed is called when Address has other answers than before.
	Changed func()
	Log     *slog.Logger

	mu    sync.Mutex
	known map[string]netip.Addr // the zero address until there is an answer
	wake  chan struct{}
}

// New returns a cache that does nothing before Run.
func New(log *slog.Logger, lookup func(ctx context.Context, network, name string) ([]netip.Addr, error)) *Cache {
	return &Cache{Lookup: lookup, Log: log, known: map[string]netip.Addr{}, wake: make(chan struct{}, 1)}
}

// Configure sets the names to know. It does not wait for answers.
func (c *Cache) Configure(names []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	maps.DeleteFunc(c.known, func(n string, _ netip.Addr) bool { return !slices.Contains(names, n) })
	for _, n := range names {
		if _, ok := c.known[n]; ok {
			continue
		}
		c.known[n] = netip.Addr{}
		select {
		case c.wake <- struct{}{}:
		default: // it is about to look anyway
		}
	}
}

// Address returns an address of the name, or the zero address if there was no
// answer yet.
func (c *Cache) Address(name string) netip.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.known[name]
}

// Run keeps the addresses up to date until ctx ends.
func (c *Cache) Run(ctx context.Context) {
	failed := map[string]bool{} // reported already
	for {
		wait := refresh
		done := supervise.Busy(ctx)
		if !c.update(ctx, failed) {
			wait = retry
		}
		done()
		select {
		case <-ctx.Done():
			return
		case <-c.wake:
		case <-time.After(wait):
		}
	}
}

// update looks up all names and tells whether that worked.
func (c *Cache) update(ctx context.Context, failed map[string]bool) bool {
	c.mu.Lock()
	names := slices.Sorted(maps.Keys(c.known))
	c.mu.Unlock()
	ok, changed := true, false
	for _, n := range names {
		short, cancel := context.WithTimeout(ctx, timeout)
		l, err := c.Lookup(short, "ip", n)
		cancel()
		if err != nil || len(l) == 0 {
			// The last address is more useful than none.
			ok = false
			if !failed[n] && ctx.Err() == nil {
				c.Log.Warn("cannot look up a server", "name", n, "error", err)
			}
			failed[n] = true
			continue
		}
		delete(failed, n)
		changed = c.set(n, l) || changed
	}
	if changed {
		c.Changed()
	}
	return ok
}

// set stores one of the addresses. An address that is still among them stays,
// as many names get their addresses in another order each time.
func (c *Cache) set(name string, l []netip.Addr) bool {
	for i := range l {
		l[i] = l[i].Unmap().WithZone("")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	old, wanted := c.known[name]
	if !wanted || slices.Contains(l, old) {
		return false
	}
	c.known[name] = l[0]
	return true
}
