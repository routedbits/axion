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

	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/supervise"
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
	// maxFrames in a second of one interface. What comes above that is lost.
	maxFrames = 20
	// longest that somebody is believed, whatever they say.
	longest   = time.Hour
	retry     = 5 * time.Second
	ethertype = 0x88cc
)

// group is an address that no bridge passes on, so whoever uses it is on the cable.
var group = net.HardwareAddr{0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e}

// Agent sends and receives.
type Agent struct {
	Log     *slog.Logger
	Version string
	Parts   *supervise.Supervisor

	mu      sync.Mutex
	options Options
	heard   map[string][]*frame // by interface
	changed chan struct{}
}

// New returns an agent that does nothing before Run and Configure.
func New(log *slog.Logger, version string, parts *supervise.Supervisor) *Agent {
	return &Agent{Log: log, Version: version, Parts: parts, heard: map[string][]*frame{}, changed: make(chan struct{}, 1)}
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
	f.Since, f.Expires = now, now.Add(min(f.ttl, longest))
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
	index    int
	mac      string // of the router, as it was announced
	port     Port
	sent     time.Time // to somebody new
	listener *supervise.Handle
}

// serve works until nothing is configured any more.
func (a *Agent) serve(ctx context.Context) error {
	out, err := newSender()
	if err != nil {
		return err
	}
	defer out.close()
	ports := map[string]*active{}
	defer func() {
		for name := range ports {
			a.drop(ports, name)
		}
	}()
	news := make(chan string, 16)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		a.mu.Lock()
		o := a.options
		a.mu.Unlock()
		a.refresh(ctx, out, o, ports, news)
		if !o.enabled() {
			return nil
		}
		for waiting := true; waiting; {
			select {
			case <-ctx.Done():
				return nil
			case <-a.changed:
				waiting = false
			case <-tick.C:
				waiting = false
			case name := <-news: // who is new has not heard us yet
				if p := ports[name]; p != nil && p.port.Send && time.Since(p.sent) > time.Second {
					a.send(out, o, name, p, hold)
					p.sent = time.Now()
				}
			}
		}
	}
}

// drop stops to listen on an interface. What was heard there is no longer true.
func (a *Agent) drop(ports map[string]*active, name string) {
	ports[name].listener.Stop()
	delete(ports, name)
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.heard, name)
}

// refresh finds the interfaces, and announces this router on them.
func (a *Agent) refresh(ctx context.Context, out *socket, o Options, ports map[string]*active, news chan<- string) {
	links, err := netif.Interfaces()
	if err != nil {
		a.Log.Warn("cannot list the interfaces", "error", err)
		return
	}
	found := map[string]net.Interface{}
	first := "" // network card, whose address stands for the router on all of them
	for _, l := range links {
		found[l.Name] = l
		if card.MatchString(l.Name) && len(l.HardwareAddr) == 6 && (first == "" || cmp.Or(cmp.Compare(len(l.Name), len(first)), cmp.Compare(l.Name, first)) < 0) {
			first = l.Name
		}
	}
	for name, p := range ports {
		now, ok := o.port(name)
		gone := found[name].Index != p.index // maybe there is another one of that name
		if !gone && p.port.Send && !now.Send {
			a.send(out, o, name, p, 0)
		}
		if gone || !ok {
			a.drop(ports, name)
		}
	}
	for name, l := range found {
		port, ok := o.port(name)
		if !ok || len(l.HardwareAddr) != 6 {
			continue
		}
		p := ports[name]
		if p == nil {
			p = &active{index: l.Index, listener: a.Parts.Go(ctx, supervise.Part{Name: "lldp:" + name, Help: "Hears the other end of this cable", Run: func(ctx context.Context) error {
				return a.listen(ctx, name, l.Index, news)
			}})}
			ports[name] = p
		}
		p.port, p.mac = port, string(l.HardwareAddr)
		if first != "" {
			p.mac = string(found[first].HardwareAddr)
		}
		if l.Flags&net.FlagRunning == 0 { // the cable is unplugged
			a.mu.Lock()
			delete(a.heard, name)
			a.mu.Unlock()
			continue
		}
		if port.Send {
			a.send(out, o, name, p, hold)
		}
	}
}

// listen hears one interface. Each has its own socket and limit, so that a flood on one
// does not make the others deaf.
func (a *Agent) listen(ctx context.Context, name string, index int, news chan<- string) error {
	s, err := newListener(index)
	if err != nil {
		return err
	}
	defer s.close()
	defer context.AfterFunc(ctx, s.close)()
	buf := make([]byte, 1600)
	var flood limit
	for {
		n, err := s.read(buf)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
		now := time.Now()
		if f, err := parse(buf[:n]); err == nil && a.hear(name, f, now) {
			select {
			case news <- name:
			default: // enough to do
			}
		}
		if d := flood.pause(now); d > 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(d):
			}
		}
	}
}

// limit counts the frames of one second.
type limit struct {
	second time.Time
	frames int
}

// pause tells how long to wait after a frame. Until then, others are lost.
func (l *limit) pause(now time.Time) time.Duration {
	if now.Sub(l.second) >= time.Second {
		l.second, l.frames = now, 0
	}
	if l.frames++; l.frames < maxFrames {
		return 0
	}
	return l.second.Add(time.Second).Sub(now)
}

func (a *Agent) send(out *socket, o Options, name string, p *active, ttl time.Duration) {
	m := announcement{mac: net.HardwareAddr(p.mac), port: name, ttl: ttl, description: p.port.Description, addresses: o.Addresses, index: p.index}
	if o.Hostname {
		m.name, _ = os.Hostname()
	}
	if o.Version {
		m.system = a.Version
	}
	if err := out.send(p.index, m.bytes()); err != nil && !errors.Is(err, unix.ENETDOWN) {
		a.Log.Debug("cannot send LLDP", "interface", name, "error", err)
	}
}
