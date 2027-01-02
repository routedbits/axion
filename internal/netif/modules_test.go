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
	full    int // of them
	zeros   int // readings that lack the limits
}

func (c *cages) Links() ([]Link, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.links), c.err
}

func (c *cages) read(name string, known *module) (*module, error) {
	time.Sleep(c.slow)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads = append(c.reads, name)
	if known == nil {
		c.full++
	}
	switch s, ok := c.serials[name]; {
	case !ok:
		return nil, unix.EOPNOTSUPP
	case s == "":
		return nil, unix.EIO
	default:
		limits := Limits{1, 2, 3, 4}
		if known != nil {
			limits = *known.Temperature.Limits
		} else if c.zeros > 0 {
			c.zeros--
			limits = Limits{}
		}
		return &module{Pluggable: Pluggable{Serial: s, Temperature: &Reading{Value: 2.5, Limits: &limits}}}, nil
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
			l, err := m.Pluggables("", true)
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

func (c *cages) set(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f()
}

func (c *cages) whole() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.full
}

func TestModules(t *testing.T) {
	c := &cages{fakeBackend: fakeBackend{links: []Link{card("eth0"), card("eth1"), card("eth2"), card("eth10"), {Name: "dum0"}}},
		serials: map[string]string{"eth0": "A", "eth1": "", "eth10": "C"}, slow: 2 * time.Second}
	with(t, c, func(m *Monitor, seen func() string, reads func() int) {
		time.Sleep(time.Second)
		if _, err := m.Pluggables("", true); !errors.Is(err, errModulesUnread) {
			t.Errorf("before the first reading: %v", err)
		}
		time.Sleep(50 * time.Second)
		if got := seen(); got != "eth0=A eth10=C " {
			t.Errorf("first reading: %s", got)
		}
		if l, err := m.Pluggables("eth10", true); err != nil || len(l) != 1 {
			t.Errorf("one: %+v, %v", l, err)
		}
		if n := reads(); n != 7 { // three times more for the empty cage
			t.Errorf("%d reads at first", n)
		}
		c.set(func() { c.full = 0 })
		time.Sleep(20 * moduleInterval)
		if n, full := reads(), c.whole(); n < 38 || n > 44 || full > 2 {
			t.Errorf("%d reads in 20 minutes, %d of everything", n, full)
		}

		// Pulled and swapped, without a change of the link.
		c.set(func() { c.serials = map[string]string{"eth0": "", "eth10": "D"} })
		time.Sleep(moduleInterval + 10*time.Second)
		if got := seen(); got != "eth10=D " {
			t.Errorf("after an interval: %s", got)
		}
		// Inserted where nothing was, and where the driver said that there is no cage.
		time.Sleep(2 * moduleInterval)
		c.set(func() { c.serials["eth0"], c.serials["eth2"] = "E", "F" })
		_ = seen()
		time.Sleep(10 * time.Second)
		if got := seen(); got != "eth0=E eth2=F eth10=D " {
			t.Errorf("after somebody asked: %s", got)
		}

		// A link that changes all the time does not keep the card busy.
		reads()
		c.set(func() { c.full = 0 })
		for range 60 {
			c.set(func() { c.links[0].CarrierChanges++ })
			time.Sleep(5 * time.Second)
		}
		c.set(func() { c.serials["eth0"] = "G" })
		if n, full := reads(), c.whole(); n < 18 || n > 24 || full < 8 {
			t.Errorf("%d reads while a link changes, %d of everything", n, full)
		}
		time.Sleep(changeInterval + 5*time.Second)
		if got := seen(); got != "eth0=G eth2=F eth10=D " {
			t.Errorf("after the last change: %s", got)
		}

		c.set(func() { c.links = c.links[1:] })
		time.Sleep(20 * time.Second)
		if got := seen(); got != "eth2=F eth10=D " {
			t.Errorf("without the card: %s", got)
		}
	})
}

// TestBadReading: what is missing at first comes with the next one, and a failure is not
// the end.
func TestBadReading(t *testing.T) {
	c := &cages{fakeBackend: fakeBackend{links: []Link{card("eth0"), card("eth1")}}, serials: map[string]string{"eth0": "A", "eth1": ""}, zeros: 1}
	with(t, c, func(m *Monitor, seen func() string, _ func() int) {
		time.Sleep(6 * time.Second)
		c.set(func() { c.serials["eth1"] = "B" })
		time.Sleep(6 * time.Second)
		if got := seen(); got != "eth0=A eth1=B " {
			t.Errorf("after a failure: %s", got)
		}
		time.Sleep(moduleInterval)
		if l, err := m.Pluggables("eth0", true); err != nil || l[0].Temperature.State() != "ok" {
			t.Errorf("%+v, %v", l, err)
		}
	})
}

// TestNoModules: a machine without cages asks once, and again if a link changes.
func TestNoModules(t *testing.T) {
	c := &cages{fakeBackend: fakeBackend{links: []Link{card("eth0")}}, serials: map[string]string{}}
	with(t, c, func(_ *Monitor, seen func() string, reads func() int) {
		time.Sleep(time.Hour)
		if n := reads(); n != 1 {
			t.Errorf("%d reads in an hour", n)
		}
		c.set(func() {
			c.links = append(c.links, card("eth1"))
			c.serials["eth1"] = "A"
		})
		time.Sleep(6 * time.Second)
		if got := seen(); got != "eth1=A " {
			t.Errorf("a new card: %s", got)
		}
	})
}

// TestCollectedModules: metrics do not keep empty cages busy, but find a module in those
// that seemed to be none.
func TestCollectedModules(t *testing.T) {
	c := &cages{fakeBackend: fakeBackend{links: []Link{card("eth0"), card("eth1")}}, serials: map[string]string{"eth0": ""}}
	with(t, c, func(m *Monitor, _ func() string, _ func() int) {
		for range 4 * 60 {
			_, _ = m.Pluggables("", false)
			time.Sleep(15 * time.Second)
		}
		c.set(func() {
			empty := 0
			for _, name := range c.reads {
				if name == "eth0" {
					empty++
				}
			}
			if empty > 11 {
				t.Errorf("an empty cage was tried %d times in an hour", empty)
			}
			c.serials["eth1"] = "A"
		})
		for range 5 {
			_, _ = m.Pluggables("", false)
			time.Sleep(15 * time.Second)
		}
		if l, err := m.Pluggables("", false); err != nil || len(l) != 1 {
			t.Errorf("%+v, %v", l, err)
		}
	})
}

// TestRefresh: a module is read when somebody wants to know now, but not as often as
// somebody can ask.
func TestRefresh(t *testing.T) {
	c := &cages{fakeBackend: fakeBackend{links: []Link{card("eth0"), card("eth1")}}, serials: map[string]string{"eth0": "A", "eth1": ""}}
	with(t, c, func(m *Monitor, seen func() string, reads func() int) {
		time.Sleep(30 * time.Second)
		reads()
		refresh := func(name string) {
			t.Helper()
			must(t, m.Refresh(context.Background(), name))
		}
		c.set(func() { c.serials["eth0"] = "B" })
		refresh("eth0")
		if got := seen(); got != "eth0=B " {
			t.Errorf("after a refresh: %s", got)
		}
		for range 10 {
			refresh("eth0")
		}
		if n := reads(); n != 1 {
			t.Errorf("%d reads for a burst of requests", n)
		}
		time.Sleep(refreshInterval)
		refresh("eth0")
		if n := reads(); n != 1 {
			t.Errorf("%d reads a second later", n)
		}
		c.set(func() { c.serials["eth1"] = "C" }) // inserted into the empty cage
		refresh("eth1")
		if got := seen(); got != "eth0=B eth1=C " {
			t.Errorf("after a refresh of an empty cage: %s", got)
		}
		refresh("eth9") // no such card

		time.Sleep(refreshInterval)
		reads()
		c.set(func() { c.serials["eth0"], c.serials["eth1"] = "D", "E" })
		refresh("") // all of them
		if got := seen(); got != "eth0=D eth1=E " {
			t.Errorf("after a refresh of all: %s", got)
		}
		refresh("")
		if n := reads(); n != 2 {
			t.Errorf("%d reads for two requests for all", n)
		}
	})
}

func TestDoubtful(t *testing.T) {
	good, missing := &Limits{-20, -18, 1, 3}, &Limits{noLight, noLight, noLight, noLight}
	for want, rx := range map[bool]*Limits{false: good, true: missing} {
		x := module{Pluggable: Pluggable{Temperature: &Reading{Limits: good}, Lanes: []Lane{{Bias: Reading{Limits: good}, TxPower: Reading{Limits: good}, RxPower: Reading{Limits: rx}}}}}
		if x.doubtful() != want {
			t.Errorf("limits %+v: doubtful %v", rx, !want)
		}
	}
	if (&module{Pluggable: Pluggable{Lanes: []Lane{{}}}}).doubtful() {
		t.Error("without limits")
	}
}
