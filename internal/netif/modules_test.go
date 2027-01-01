package netif

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"
)

// cages has modules by interface. Without one, a cage is empty, or there is none at all.
type cages struct {
	fakeBackend
	mu      sync.Mutex
	serials map[string]string
	slow    time.Duration
	reads   []string
}

func (c *cages) Links() ([]Link, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.links), c.err
}

func (c *cages) read(name string, _ *module) (*module, error) {
	time.Sleep(c.slow)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads = append(c.reads, name)
	switch s, ok := c.serials[name]; {
	case !ok:
		return nil, unix.EOPNOTSUPP
	case s == "":
		return nil, unix.EIO
	default:
		return &module{Pluggable: Pluggable{Serial: s}}, nil
	}
}

// with runs a test with a monitor and a clock that passes at once.
func with(t *testing.T, c *cages, f func(m *Monitor, seen func() string, reads func() int)) {
	synctest.Test(t, func(t *testing.T) {
		m := NewMonitor(c)
		m.readModule = c.read
		ctx, cancel := context.WithCancel(t.Context())
		go m.Run(ctx)
		go m.RunModules(ctx)
		f(m, func() string {
			t.Helper()
			begin := time.Now()
			l, err := m.Pluggables("")
			must(t, err)
			if time.Since(begin) > 0 {
				t.Error("waited for the modules")
			}
			out := ""
			for _, x := range l {
				if age := time.Since(x.ReadAt); age > moduleInterval+time.Minute {
					t.Errorf("%s was read %v ago", x.Interface, age)
				}
				out += x.Interface + "=" + x.Serial + " "
			}
			return out
		}, func() int {
			c.mu.Lock()
			defer c.mu.Unlock()
			n := len(c.reads)
			c.reads = nil
			return n
		})
		cancel()
		time.Sleep(time.Minute) // a reading may be in progress
	})
}

func card(name string) Link { return Link{Name: name, MAC: name, Hardware: &Hardware{}} }

func TestModules(t *testing.T) {
	c := &cages{fakeBackend: fakeBackend{links: []Link{card("eth0"), card("eth1"), card("eth2"), card("eth10"), {Name: "dum0"}}},
		serials: map[string]string{"eth0": "A", "eth1": "", "eth10": "C"}, slow: 2 * time.Second}
	with(t, c, func(m *Monitor, seen func() string, reads func() int) {
		time.Sleep(time.Second)
		if _, err := m.Pluggables(""); !errors.Is(err, errModulesUnread) {
			t.Errorf("before the first reading: %v", err)
		}
		time.Sleep(20 * time.Second)
		if got := seen(); got != "eth0=A eth10=C " {
			t.Errorf("first reading: %s", got)
		}
		if l, err := m.Pluggables("eth10"); err != nil || len(l) != 1 {
			t.Errorf("one: %+v, %v", l, err)
		}
		if n := reads(); n != 4 {
			t.Errorf("%d reads at first", n)
		}
		time.Sleep(10 * moduleInterval)
		if n := reads(); n < 27 || n > 33 { // three cages
			t.Errorf("%d reads in ten minutes", n)
		}

		// Pulled, inserted and swapped, without a change of the link.
		c.mu.Lock()
		c.serials = map[string]string{"eth0": "", "eth1": "B", "eth10": "D"}
		c.mu.Unlock()
		time.Sleep(moduleInterval + 10*time.Second)
		if got := seen(); got != "eth1=B eth10=D " {
			t.Errorf("after an interval: %s", got)
		}

		// A link that changes all the time only has its own card read more often.
		reads()
		for range 60 {
			c.mu.Lock()
			c.links[0].CarrierChanges++
			c.serials["eth0"] = "E"
			c.mu.Unlock()
			time.Sleep(5 * time.Second)
		}
		if got := seen(); got != "eth0=E eth1=B eth10=D " {
			t.Errorf("after changes of the link: %s", got)
		}
		if n := reads(); n < 60 || n > 80 {
			t.Errorf("%d reads while a link changes", n)
		}
	})
}

// TestNoModules: a machine without cages asks once, and again if a link changes.
func TestNoModules(t *testing.T) {
	c := &cages{fakeBackend: fakeBackend{links: []Link{card("eth0")}}, serials: map[string]string{}}
	with(t, c, func(_ *Monitor, seen func() string, reads func() int) {
		time.Sleep(time.Hour)
		if n, got := reads(), seen(); n != 1 || got != "" {
			t.Errorf("%d reads in an hour: %s", n, got)
		}
		c.mu.Lock()
		c.links = append(c.links, card("eth1"))
		c.serials["eth1"] = "A"
		c.mu.Unlock()
		time.Sleep(6 * time.Second)
		if got := seen(); got != "eth1=A " {
			t.Errorf("a new card: %s", got)
		}
		reads()
		time.Sleep(10 * moduleInterval)
		if n := reads(); n < 9 || n > 11 {
			t.Errorf("%d reads in ten minutes", n)
		}
	})
}
