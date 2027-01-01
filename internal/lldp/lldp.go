// Package lldp tells the other end of a cable who this router is, and listens to what it
// says (IEEE 802.1AB).
package lldp

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Port is an interface that takes part.
type Port struct {
	Send bool
	// Description is sent, if there is one.
	Description string
}

// Options say what to do. Without ports, nothing is open and nothing runs.
type Options struct {
	Ports map[string]Port
	// Others is for all network cards that are not in Ports, if it is not nil.
	Others *Port
	// Off are network cards that Others does not mean.
	Off []string
	// Descriptions of the network cards that Others means.
	Descriptions map[string]string
	Hostname     bool
	Version      bool
	Addresses    []netip.Addr
}

func (o Options) enabled() bool { return len(o.Ports) > 0 || o.Others != nil }

func (o Options) port(name string) (Port, bool) {
	if p, ok := o.Ports[name]; ok {
		return p, true
	}
	if o.Others == nil || !card.MatchString(name) || slices.Contains(o.Off, name) {
		return Port{}, false
	}
	p := *o.Others
	p.Description = o.Descriptions[name]
	return p, true
}

var card = regexp.MustCompile(`^eth[0-9]+$`)

// Neighbor is what the other end of a cable says about itself.
type Neighbor struct {
	Interface       string       `json:"interface"`
	Chassis         string       `json:"chassis"`
	Port            string       `json:"port"`
	PortDescription string       `json:"port_description,omitempty"`
	System          string       `json:"system,omitempty"`
	Description     string       `json:"description,omitempty"` // of the system
	Addresses       []netip.Addr `json:"addresses"`             // for its management
	Since           time.Time    `json:"since"`
	Expires         time.Time    `json:"expires"` // unless it is heard again
}

const (
	interval = 30 * time.Second
	hold     = 4 * interval // how long others believe us
	// maxNeighbors of one interface. On a cable there is one, behind a simple switch
	// there may be more.
	maxNeighbors = 8
	// maxFrames in a second, of all interfaces together. What comes above that is lost.
	maxFrames = 200
	retry     = 5 * time.Second
	ethertype = 0x88cc
)

// group is an address that no bridge passes on.
var group = net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}

// Agent sends and receives.
type Agent struct {
	Log     *slog.Logger
	Version string

	mu      sync.Mutex
	options Options
	heard   map[string][]*frame // by interface
	conn    *socket             // nil while nothing is configured
	changed chan struct{}
}

// New returns an agent that does nothing before Run and Configure.
func New(log *slog.Logger, version string) *Agent {
	return &Agent{Log: log, Version: version, heard: map[string][]*frame{}, changed: make(chan struct{}, 1)}
}

// Configure sets what to do.
func (a *Agent) Configure(o Options) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.options = o
	a.forget(time.Now())
	select {
	case a.changed <- struct{}{}:
	default: // one is waiting already
	}
	if a.conn != nil {
		a.conn.wake()
	}
}

// Neighbors lists who was heard, by interface.
func (a *Agent) Neighbors() []Neighbor {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.forget(time.Now())
	out := []Neighbor{}
	for name, l := range a.heard {
		for _, f := range l {
			n := f.Neighbor
			n.Interface, n.Addresses = name, append([]netip.Addr{}, n.Addresses...)
			out = append(out, n)
		}
	}
	slices.SortFunc(out, func(x, y Neighbor) int {
		return cmp.Or(cmp.Compare(len(x.Interface), len(y.Interface)), strings.Compare(x.Interface, y.Interface), x.Since.Compare(y.Since), strings.Compare(x.Chassis, y.Chassis))
	})
	return out
}

// forget removes who has not been heard for too long, or on interfaces that are not
// asked for any more.
func (a *Agent) forget(now time.Time) {
	for name, l := range a.heard {
		l = slices.DeleteFunc(l, func(f *frame) bool { return !now.Before(f.Expires) })
		if _, ok := a.options.port(name); !ok || len(l) == 0 {
			delete(a.heard, name)
			continue
		}
		a.heard[name] = l
	}
}

// hear stores what somebody said, and tells whether they are new.
func (a *Agent) hear(name string, f frame, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.options.port(name); !ok {
		return false
	}
	a.forget(now)
	l := a.heard[name]
	i := slices.IndexFunc(l, func(o *frame) bool { return o.id == f.id })
	if f.ttl == 0 { // they say goodbye
		if i >= 0 {
			a.heard[name] = slices.Delete(l, i, i+1)
		}
		return false
	}
	f.Since, f.Expires = now, now.Add(f.ttl)
	if i >= 0 {
		f.Since = l[i].Since
		l[i] = &f
		return false
	}
	if len(l) >= maxNeighbors {
		return false
	}
	a.heard[name] = append(l, &f)
	return true
}

// Run works until ctx ends.
func (a *Agent) Run(ctx context.Context) {
	stop := context.AfterFunc(ctx, func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.conn != nil {
			a.conn.wake()
		}
	})
	defer stop()
	for ctx.Err() == nil {
		a.mu.Lock()
		enabled := a.options.enabled()
		a.mu.Unlock()
		var again <-chan time.Time
		if enabled {
			err := a.serve(ctx)
			if err == nil {
				continue
			}
			a.Log.Error("LLDP does not work", "error", err)
			again = time.After(retry)
		}
		select {
		case <-ctx.Done():
		case <-a.changed:
		case <-again:
		}
	}
}

// active is an interface that is in use.
type active struct {
	index int
	mac   string
	port  Port
	sent  time.Time // to somebody new
}

// serve works until nothing is configured any more.
func (a *Agent) serve(ctx context.Context) error {
	s, err := open()
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.conn = s
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.conn = nil
		a.mu.Unlock()
		s.close()
	}()

	ports := map[string]active{}
	var due, second time.Time
	frames := 0
	buf := make([]byte, 2048)
	for ctx.Err() == nil {
		a.mu.Lock()
		changed := false
		select {
		case <-a.changed:
			changed = true
		default:
		}
		o := a.options
		a.mu.Unlock()
		if now := time.Now(); changed || !now.Before(due) {
			a.refresh(s, o, ports)
			due = now.Add(interval)
		}
		if !o.enabled() {
			return nil
		}
		n, index, err := s.read(buf, due, func() bool { return len(a.changed) > 0 || ctx.Err() != nil })
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil {
			return err
		}
		// Whoever floods the cable gets no more of the processor than this.
		now := time.Now()
		if now.Sub(second) >= time.Second {
			second, frames = now, 0
		}
		if frames++; frames > maxFrames {
			select {
			case <-ctx.Done():
			case <-time.After(second.Add(time.Second).Sub(now)):
			}
		}
		f, err := parse(buf[:n])
		if err != nil {
			continue
		}
		for name, p := range ports {
			// Who is new has not heard us yet.
			if p.index == index && a.hear(name, f, now) && p.port.Send && now.Sub(p.sent) > time.Second {
				a.send(s, o, name, p, hold)
				p.sent = now
				ports[name] = p
			}
		}
	}
	return nil
}

// refresh finds the interfaces, and announces this router on them.
func (a *Agent) refresh(s *socket, o Options, ports map[string]active) {
	links, err := net.Interfaces()
	if err != nil {
		a.Log.Warn("cannot list the interfaces", "error", err)
		return
	}
	found := map[string]net.Interface{}
	for _, l := range links {
		found[l.Name] = l
	}
	for name, p := range ports {
		now, ok := o.port(name)
		if l := found[name]; l.Index != p.index { // it is gone, maybe there is another
			delete(ports, name)
			continue
		}
		if !ok || !now.Send && p.port.Send {
			if p.port.Send {
				a.send(s, o, name, p, 0)
			}
		}
		if !ok {
			s.leave(p.index)
			delete(ports, name)
		}
	}
	for name, l := range found {
		port, ok := o.port(name)
		if !ok || len(l.HardwareAddr) != 6 {
			continue
		}
		if _, known := ports[name]; !known {
			if err := s.join(l.Index); err != nil {
				a.Log.Warn("cannot listen for LLDP", "interface", name, "error", err)
				continue
			}
		}
		p := active{index: l.Index, mac: string(l.HardwareAddr), port: port}
		ports[name] = p
		if l.Flags&net.FlagRunning == 0 { // the cable is unplugged
			a.mu.Lock()
			delete(a.heard, name)
			a.mu.Unlock()
			continue
		}
		if port.Send {
			a.send(s, o, name, p, hold)
		}
	}
}

func (a *Agent) send(s *socket, o Options, name string, p active, ttl time.Duration) {
	m := announcement{mac: net.HardwareAddr(p.mac), port: name, ttl: ttl, description: p.port.Description, addresses: o.Addresses, index: p.index}
	if o.Hostname {
		m.name, _ = os.Hostname()
	}
	if o.Version {
		m.system = a.Version
	}
	if err := s.send(p.index, m.bytes()); err != nil && !errors.Is(err, unix.ENETDOWN) {
		a.Log.Debug("cannot send LLDP", "interface", name, "error", err)
	}
}
