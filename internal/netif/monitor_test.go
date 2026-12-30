package netif

import (
	"errors"
	"testing"
	"time"
)

type fakeBackend struct {
	Backend
	links []Link
	err   error
}

func (f *fakeBackend) Links() ([]Link, error) { return append([]Link(nil), f.links...), f.err }

func TestMonitor(t *testing.T) {
	clock := time.Unix(1000, 0)
	b := &fakeBackend{links: []Link{{Name: "eth0"}}}
	m := NewMonitor(b)
	m.now = func() time.Time { return clock }
	get := func() Link {
		t.Helper()
		l, err := m.Links()
		must(t, err)
		return l[0]
	}
	// step lets time pass with constant traffic.
	step := func(n int, rx, packets uint64) {
		for range n {
			clock = clock.Add(5 * time.Second)
			b.links[0].RxBytes += 5 * rx
			b.links[0].TxPackets += 5 * packets
			m.sample()
		}
	}

	m.sample()
	if l := get(); l.Rates != nil || !l.LastChange.IsZero() {
		t.Errorf("nothing was observed yet: %+v", l)
	}
	step(2, 1000, 3)
	if r := get().Rates; r == nil || *r != (Rates{Seconds: 10, RxBits: 8000, TxPackets: 3}) {
		t.Errorf("rates %+v", r)
	}
	step(20, 0, 0) // old traffic leaves the window
	if r := get().Rates; r == nil || r.RxBits != 0 || r.Seconds > 30 {
		t.Errorf("rates %+v after silence", r)
	}

	b.links[0].CarrierChanges += 2
	step(1, 0, 0)
	flap := clock
	step(3, 0, 0)
	if at := get().LastChange; !at.Equal(flap) {
		t.Errorf("last change %v, want %v", at, flap)
	}

	// The interface is replaced by a new one with the same name.
	b.links = nil
	step2 := func() { clock = clock.Add(5 * time.Second); m.sample() }
	step2()
	b.links = []Link{{Name: "eth0", Counters: Counters{TxPackets: 1}}}
	step2()
	clock = clock.Add(5 * time.Second)
	if l := get(); l.Rates == nil || l.Rates.TxPackets != 0 || !l.LastChange.IsZero() {
		t.Errorf("%+v", l)
	}

	b.err = errors.New("no netlink")
	m.sample()
	if _, err := m.Links(); err == nil {
		t.Error("error hidden")
	}
}

// Users see what they have configured, not the device for the outer tag.
func TestMonitorVLANs(t *testing.T) {
	m := NewMonitor(&fakeBackend{links: []Link{
		{Name: "eth0"},
		{Name: "eth0.5", VLAN: &VLANTag{Parent: "eth0", ID: 5, Protocol: Dot1Q}},
		{Name: "eth0.7", VLAN: &VLANTag{Parent: "eth0.s200", ID: 100, Protocol: Dot1Q}},
		{Name: "eth0.s200", VLAN: &VLANTag{Parent: "eth0", ID: 200, Protocol: Dot1AD}},
	}})
	l, err := m.Links()
	must(t, err)
	if len(l) != 3 || l[1].VLAN.Outer != nil || l[1].VLAN.ID != 5 {
		t.Fatalf("got %+v", l)
	}
	if v := l[2].VLAN; v.Parent != "eth0" || v.ID != 100 || v.Outer == nil || *v.Outer != (OuterTag{200, Dot1AD}) {
		t.Errorf("got %+v", v)
	}
}
