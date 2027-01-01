package netif

import (
	"context"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/supervise"
)

const (
	sampleInterval = 5 * time.Second
	sampleWindow   = 6 // samples, which makes rates averages over 30 seconds
)

// Monitor adds what needs observation over time to the links of a Backend:
// rates, the time of the last carrier change, and the modules of cards. Its links are for users: VLANs
// have all of their tags.
type Monitor struct {
	Backend
	now        func() time.Time // replaced in tests, like the next
	readModule func(name string, known *module) (*module, error)
	plugged    chan struct{} // the link of a card has changed

	mu      sync.Mutex
	samples []sample // oldest first
	changed map[string]time.Time
	modules modules
}

type sample struct {
	at    time.Time
	links map[string]Link
}

// NewMonitor returns a Monitor. Run must be called to collect samples.
func NewMonitor(b Backend) *Monitor {
	return &Monitor{Backend: b, now: time.Now, readModule: readModule, plugged: make(chan struct{}, 1), changed: map[string]time.Time{}}
}

// Run takes samples until the context ends.
func (m *Monitor) Run(ctx context.Context) {
	t := time.NewTicker(sampleInterval)
	defer t.Stop()
	for {
		done := supervise.Busy(ctx)
		m.sample()
		done()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *Monitor) sample() {
	links, err := m.Backend.Links()
	if err != nil {
		return // the next one may work
	}
	s := sample{m.now(), make(map[string]Link, len(links))}
	for _, l := range links {
		s.links[l.Name] = l
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if n := len(m.samples); n > 0 {
		for name, l := range s.links {
			if old, ok := m.samples[n-1].links[name]; ok && old.CarrierChanges != l.CarrierChanges {
				m.changed[name] = s.at
			}
			if old, ok := m.samples[n-1].links[name]; l.Hardware != nil && (!ok || old.CarrierChanges != l.CarrierChanges || old.MAC != l.MAC) {
				select {
				case m.plugged <- struct{}{}:
				default: // it will look at all of them
				}
			}
		}
	}
	for name := range m.changed {
		if _, ok := s.links[name]; !ok {
			delete(m.changed, name)
		}
	}
	m.samples = append(m.samples, s)
	if len(m.samples) > sampleWindow {
		m.samples = append([]sample(nil), m.samples[1:]...)
	}
}

// Links implements Backend.
func (m *Monitor) Links() ([]Link, error) {
	links, err := m.Backend.Links()
	if err != nil {
		return nil, err
	}
	links = present(links)
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range links {
		l := &links[i]
		l.LastChange = m.changed[l.Name]
		for _, s := range m.samples {
			if old, ok := s.links[l.Name]; ok {
				l.Rates = rates(old.Counters, l.Counters, now.Sub(s.at).Seconds())
				if l.Rates != nil {
					break
				}
			}
		}
	}
	return links, nil
}

// rates returns nothing if the counters started again, because the interface
// was replaced by another one with its name.
func rates(old, cur Counters, seconds float64) *Rates {
	if seconds < 1 || cur.RxBytes < old.RxBytes || cur.TxBytes < old.TxBytes || cur.RxPackets < old.RxPackets || cur.TxPackets < old.TxPackets {
		return nil
	}
	per := func(old, cur uint64) float64 { return float64(cur-old) / seconds }
	return &Rates{
		Seconds: seconds,
		RxBits:  8 * per(old.RxBytes, cur.RxBytes), TxBits: 8 * per(old.TxBytes, cur.TxBytes),
		RxPackets: per(old.RxPackets, cur.RxPackets), TxPackets: per(old.TxPackets, cur.TxPackets),
	}
}
