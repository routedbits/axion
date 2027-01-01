// Package sflow tells collectors what passes through this router, from samples of packets.
// Nothing in it grows with the traffic or the number of connections.
package sflow

import (
	"cmp"
	"context"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mdlayher/netlink"

	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/vrf"
)

const (
	flush   = time.Second // samples wait no longer
	retry   = 5 * time.Second
	timeout = 200 * time.Millisecond // for a collector, as the others wait
	// renew is how long a connection is used. The address of this side may be gone.
	renew = time.Minute
	// most samples in a second. Above that the kernel drops them, and collectors learn how
	// many.
	most = 5000
)

// Collector receives the samples.
type Collector struct {
	Name     string
	Address  netip.AddrPort
	Instance string // routing instance, "" for the default one
}

// Options say what to do. Without interfaces, nothing is open and nothing runs.
type Options struct {
	// Agent is the address that identifies this router. If it is not valid, that of the first
	// connection is used.
	Agent      netip.Addr
	Collectors []Collector
	Interfaces map[string]int // and one of how many packets
	Interval   time.Duration  // between counters
}

// Status is what was sent.
type Status struct {
	Agent      string            `json:"agent,omitempty"`
	Lost       uint64            `json:"lost"` // samples, as there were too many
	Interfaces []InterfaceStatus `json:"interfaces"`
	Collectors []CollectorStatus `json:"collectors"`
	Error      string            `json:"error,omitempty"`
}

// InterfaceStatus is for one interface.
type InterfaceStatus struct {
	Name    string `json:"name"`
	Index   int    `json:"index"` // by which collectors know it, 0 if it does not exist
	Rate    int    `json:"rate"`  // one of how many packets
	Samples uint64 `json:"samples"`
}

// CollectorStatus is for one collector.
type CollectorStatus struct {
	Name      string         `json:"name"`
	Address   netip.AddrPort `json:"address"`
	Instance  string         `json:"instance,omitempty"`
	Datagrams uint64         `json:"datagrams"`
	Failed    uint64         `json:"failed"` // datagrams that could not be sent
	Error     string         `json:"error,omitempty"`
}

// Agent sends samples.
type Agent struct {
	Log *slog.Logger
	// Counters lists those of all interfaces.
	Counters func() ([]Counters, error)

	mu      sync.Mutex
	options Options
	status  Status
	samples map[string]uint64
	changed chan struct{}
}

// New returns an agent that does nothing before Run and Configure.
func New(log *slog.Logger, counters func() ([]Counters, error)) *Agent {
	return &Agent{Log: log, Counters: counters, samples: map[string]uint64{}, changed: make(chan struct{}, 1)}
}

func (o Options) enabled() bool { return len(o.Interfaces) > 0 && len(o.Collectors) > 0 }

// Configure sets what to do.
func (a *Agent) Configure(o Options) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if o.enabled() && same(o, a.options) {
		return
	}
	a.options, a.status, a.samples = o, Status{}, map[string]uint64{}
	select {
	case a.changed <- struct{}{}:
	default: // one is waiting already
	}
}

func same(a, b Options) bool {
	if a.Agent != b.Agent || a.Interval != b.Interval || !slices.Equal(a.Collectors, b.Collectors) || len(a.Interfaces) != len(b.Interfaces) {
		return false
	}
	for name, rate := range a.Interfaces {
		if b.Interfaces[name] != rate {
			return false
		}
	}
	return true
}

// Status tells what was sent since the configuration has changed.
func (a *Agent) Status() Status {
	index := map[string]int{}
	all, _ := net.Interfaces()
	for _, i := range all {
		index[i.Name] = i.Index
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.status
	s.Collectors, s.Interfaces = append([]CollectorStatus{}, s.Collectors...), []InterfaceStatus{}
	for name, rate := range a.options.Interfaces {
		s.Interfaces = append(s.Interfaces, InterfaceStatus{Name: name, Index: index[name], Rate: rate, Samples: a.samples[name]})
	}
	for _, c := range a.options.Collectors[len(s.Collectors):] { // nothing was sent yet
		s.Collectors = append(s.Collectors, CollectorStatus{Name: c.Name, Address: c.Address, Instance: c.Instance})
	}
	slices.SortFunc(s.Interfaces, func(x, y InterfaceStatus) int {
		return cmp.Or(cmp.Compare(len(x.Name), len(y.Name)), strings.Compare(x.Name, y.Name))
	})
	return s
}

// Run works until ctx ends.
func (a *Agent) Run(ctx context.Context) {
	last := ""
	for ctx.Err() == nil {
		a.mu.Lock()
		select {
		case <-a.changed: // these are the latest
		default:
		}
		o := a.options
		a.mu.Unlock()
		var again <-chan time.Time
		if o.enabled() {
			begun := time.Now()
			err := a.serve(ctx, o)
			if err == nil || time.Since(begun) > time.Minute { // it has worked
				last = ""
			}
			if err == nil {
				continue
			}
			if err.Error() != last {
				last = err.Error()
				a.Log.Error("sFlow does not work", "error", err)
			}
			a.mu.Lock()
			if len(a.changed) == 0 {
				a.status.Error = last
			}
			a.mu.Unlock()
			again = time.After(retry)
		}
		select {
		case <-ctx.Done():
		case <-a.changed:
		case <-again:
		}
	}
}

// session is what belongs to one configuration.
type session struct {
	*Agent
	options Options
	writer  writer
	conns   []net.Conn
	tried   time.Time
	dialed  []time.Time
	status  []CollectorStatus
	last    uint32 // number of the last sample
	started bool
	lost    uint64
	missing uint32 // that no collector knows about yet
	samples map[string]uint64
}

// serve works until the configuration changes.
func (a *Agent) serve(ctx context.Context, o Options) error {
	in, err := listen()
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	now := time.Now()
	s := session{Agent: a, options: o, conns: make([]net.Conn, len(o.Collectors)), dialed: make([]time.Time, len(o.Collectors)), samples: map[string]uint64{},
		writer: writer{agent: o.Agent, started: now, sources: map[uint32]*source{}}}
	for _, c := range o.Collectors {
		s.status = append(s.status, CollectorStatus{Name: c.Name, Address: c.Address, Instance: c.Instance})
	}
	defer func() {
		for _, c := range s.conns {
			if c != nil {
				_ = c.Close()
			}
		}
	}()
	second, budget, sent, counted := now, most, now, time.Time{}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-a.changed:
			return nil
		default:
		}
		if s.dial(ctx, now); now.Sub(counted) >= o.Interval && o.Interval > 0 {
			counted = now
			s.count(now)
		}
		msgs, err := receive(in, now.Add(flush/2))
		if err != nil {
			return err
		}
		now = time.Now()
		for _, m := range msgs {
			s.take(m, now)
		}
		if now.Sub(sent) >= flush {
			s.send(now)
			sent = now
			s.publish()
		}
		if now.Sub(second) >= time.Second {
			second, budget = now, most
		}
		if budget -= len(msgs); budget <= 0 {
			time.Sleep(time.Until(second.Add(time.Second)))
			now = time.Now()
		}
	}
}

// take adds a sample of the kernel.
func (s *session) take(m netlink.Message, now time.Time) {
	p, seq, ok := parse(m)
	if m.Header.Type != logPacket {
		return
	}
	if seq != nil {
		if missing := *seq - s.last - 1; s.started && missing < 1<<31 { // or it counts from the beginning again
			s.lost += uint64(missing)
			s.missing += missing
		}
		s.last, s.started = *seq, true
	}
	if _, known := s.options.Interfaces[p.name]; !ok || !known {
		return
	}
	s.samples[p.name]++
	s.writer.flow(&p, s.missing)
	s.missing = 0
	if s.writer.full() {
		s.send(now)
	}
}

// count adds the counters of the interfaces.
func (s *session) count(now time.Time) {
	l, err := s.Counters()
	if err != nil {
		s.Log.Warn("cannot read the counters of interfaces", "error", err)
		return
	}
	for i := range l {
		if _, ok := s.options.Interfaces[l[i].Name]; !ok {
			continue
		}
		s.writer.counters(&l[i])
		if s.writer.full() {
			s.send(now)
		}
	}
}

// dial connects to collectors that there is no connection to, or an old one.
func (s *session) dial(ctx context.Context, now time.Time) {
	if now.Sub(s.tried) < retry {
		return
	}
	s.tried = now
	for i, c := range s.options.Collectors {
		if s.conns[i] != nil && now.Sub(s.dialed[i]) < renew {
			continue
		}
		conn, err := outbound.DialerIn(vrf.Device(c.Instance)).DialContext(ctx, "udp", c.Address.String())
		if err != nil {
			s.status[i].Error = err.Error()
			continue
		}
		if s.conns[i] != nil {
			_ = s.conns[i].Close()
		}
		s.conns[i], s.dialed[i] = conn, now
		if local, ok := conn.LocalAddr().(*net.UDPAddr); ok && !s.writer.agent.IsValid() {
			s.writer.agent = local.AddrPort().Addr().Unmap().WithZone("")
		}
	}
}

// send gives a datagram to all collectors.
func (s *session) send(now time.Time) {
	if !s.writer.agent.IsValid() { // there is no connection yet
		s.writer.body, s.writer.samples = s.writer.body[:0], 0
		return
	}
	b := s.writer.take(now)
	if b == nil {
		return
	}
	for i, c := range s.conns {
		if c == nil {
			s.status[i].Failed++
			continue
		}
		_ = c.SetWriteDeadline(time.Now().Add(timeout))
		if _, err := c.Write(b); err != nil {
			s.status[i].Failed++
			s.status[i].Error = err.Error()
			// The route or the address may be another one now.
			_ = c.Close()
			s.conns[i] = nil
			continue
		}
		s.status[i].Datagrams++
		s.status[i].Error = ""
	}
}

// publish shows the numbers to others.
func (s *session) publish() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.changed) > 0 { // they are for another configuration
		return
	}
	s.Agent.status = Status{Lost: s.lost, Collectors: slices.Clone(s.status)}
	if s.writer.agent.IsValid() {
		s.Agent.status.Agent = s.writer.agent.String()
	}
	s.Agent.samples = maps.Clone(s.samples)
}
