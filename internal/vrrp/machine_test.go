package vrrp

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

// network lets machines hear each other, with a clock of its own.
type network struct {
	now      time.Time
	machines []*machine
	deaf     map[*machine]bool // neither hears nor is heard
	changes  int
}

func (n *network) do(m *machine, a action) {
	if a.Active || a.Passive {
		n.changes++
	}
	if a.Send == nil || n.deaf[m] {
		return
	}
	for _, other := range n.machines {
		if other != m && !n.deaf[other] {
			n.do(other, other.hear(n.now, advertisement{id: 1, priority: *a.Send, interval: m.interval}, m.local))
		}
	}
}

func (n *network) add(m *machine) *machine {
	n.machines = append(n.machines, m)
	n.do(m, m.start(n.now))
	return m
}

func (n *network) wait(d time.Duration) {
	for end := n.now.Add(d); n.now.Before(end); n.now = n.now.Add(centisecond) {
		for _, m := range slices.Clone(n.machines) {
			n.do(m, m.tick(n.now))
		}
	}
}

func router(priority uint8, last byte) *machine {
	return &machine{id: 1, priority: priority, interval: time.Second, preempt: true, local: netip.AddrFrom4([4]byte{192, 0, 2, last})}
}

func (n *network) want(t *testing.T, what string, active ...*machine) {
	t.Helper()
	for i, m := range n.machines {
		if m.active != slices.Contains(active, m) {
			t.Errorf("%s: router %d active is %v", what, i, m.active)
		}
	}
}

func TestElection(t *testing.T) {
	n := &network{now: time.Unix(0, 0), deaf: map[*machine]bool{}}
	a, b, c := n.add(router(200, 1)), n.add(router(100, 2)), n.add(router(100, 3))
	n.wait(3 * time.Second)
	n.want(t, "too early")
	n.wait(time.Second)
	n.want(t, "highest priority", a)
	n.wait(time.Minute)
	if n.changes != 1 {
		t.Errorf("%d changes without a reason", n.changes)
	}

	n.deaf[a] = true // its cable is cut
	n.wait(5 * time.Second)
	if !a.active || b.active == c.active {
		t.Errorf("one of the others takes over: %v %v %v", a.active, b.active, c.active)
	}
	delete(n.deaf, a)
	n.wait(5 * time.Second)
	n.want(t, "it is back", a)

	n.do(a, a.stop())
	n.machines = n.machines[1:]
	n.wait(time.Second)
	if b.active == c.active {
		t.Errorf("who gives up does not let others wait: %v %v", b.active, c.active)
	}
	n.wait(time.Minute)
	if b.active == c.active {
		t.Errorf("two of the same priority: %v %v", b.active, c.active)
	}
}

// TestSamePriority: after both were active, the higher address stays.
func TestSamePriority(t *testing.T) {
	n := &network{now: time.Unix(0, 0), deaf: map[*machine]bool{}}
	a, b := n.add(router(100, 1)), n.add(router(100, 2))
	n.deaf[a] = true
	n.wait(5 * time.Second)
	n.want(t, "apart", a, b)
	delete(n.deaf, a)
	n.wait(2 * time.Second)
	n.want(t, "together", b)
}

func TestPreemption(t *testing.T) {
	n := &network{now: time.Unix(0, 0), deaf: map[*machine]bool{}}
	b := n.add(router(100, 2))
	n.wait(5 * time.Second)
	a := router(200, 1)
	a.delay = time.Minute
	n.add(a)
	n.wait(50 * time.Second)
	n.want(t, "waits for its routes", b)
	n.wait(15 * time.Second)
	n.want(t, "after the delay", a)

	a.setPriority(n.now, 50) // its uplink is gone
	n.wait(5 * time.Second)
	n.want(t, "lower priority", b)
	a.setPriority(n.now, 200)
	n.wait(50 * time.Second)
	n.want(t, "waits again", b)
	n.wait(15 * time.Second)
	n.want(t, "after the delay again", a)

	c := router(250, 3)
	c.preempt = false
	n.add(c)
	n.wait(time.Minute)
	n.want(t, "no preemption", a)
	n.deaf[a] = true
	n.wait(5 * time.Second)
	n.want(t, "but it helps out", a, c)

	o := router(owner, 9)
	n.add(o)
	n.wait(time.Second)
	n.want(t, "the address is its own", a, o)
}

// TestIntervals: a router believes the interval of the one that it hears.
func TestIntervals(t *testing.T) {
	n := &network{now: time.Unix(0, 0), deaf: map[*machine]bool{}}
	a, b := router(200, 1), router(100, 2)
	a.interval = 5 * time.Second
	n.add(b)
	n.add(a)
	n.wait(30 * time.Second)
	n.want(t, "slower than the other one", a)
	n.changes = 0
	n.wait(time.Minute)
	if n.changes > 0 {
		t.Errorf("%d changes", n.changes)
	}
}
