package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/supervise"
	"github.com/routedbits/axion/internal/vrf"
)

const (
	pulse     = time.Second // between questions
	maxMisses = 3           // in a row, until a server counts as broken
	startTime = 15 * time.Second
	minPause  = time.Second // until the next start after a failure
	maxPause  = time.Minute
	// proof is how long a server has to answer after a failure before its addresses
	// come back, so that routes do not flap.
	proof = 10 * time.Second
	// verify is how many pulses pass until the interface is looked at again.
	verify = 10
)

// runner looks after one server.
type runner struct {
	m      *Manager
	name   string
	handle *supervise.Handle
	wake   chan struct{}

	mu     sync.Mutex
	server Server
	status ServerStatus
	zones  map[string]zoneState

	// Only for run.
	running bool
	conf    string // that it was started with
	misses  int
	pause   time.Duration
	next    time.Time // start
	good    time.Time // since when it answers
	proof   time.Duration
	turn    int
	placed  bool // the service addresses
	// placedAs is the configuration when that was last done.
	placedAs string
}

type zoneState struct {
	sent    string // checksum of what Knot was told to load
	loaded  string // of what it has
	until   time.Time
	problem string
}

func (r *runner) dir() string { return filepath.Join(r.m.Dir, r.name) }

// run works until ctx ends. The server goes on.
func (r *runner) run(ctx context.Context) {
	r.adopt()
	t := time.NewTicker(pulse)
	defer t.Stop()
	for ctx.Err() == nil {
		r.step(ctx)
		select {
		case <-ctx.Done():
		case <-r.wake:
		case <-t.C:
		}
	}
}

// adopt finds out what an earlier daemon has left.
func (r *runner) adopt() {
	r.mu.Lock()
	r.zones = map[string]zoneState{} // everything is loaded again
	r.mu.Unlock()
	l, _ := r.m.Processes.RunningDNS()
	b, err := os.ReadFile(filepath.Join(r.dir(), confFile))
	r.running, r.conf = err == nil && slices.Contains(l, r.name), string(b)
	r.misses, r.good = 0, time.Now()
	link, err := r.m.link(Device(r.name))
	r.placed = err == nil && link != nil
}

func (r *runner) set(state, problem string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.status.State != state {
		r.status.State, r.status.Since = state, time.Now()
	}
	r.status.Problem = problem
}

func (r *runner) setZone(name string, f func(z *zoneState)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	z := r.zones[name]
	f(&z)
	r.zones[name] = z
}

func (r *runner) zone(name string) zoneState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.zones[name]
}

// step does what is necessary now.
func (r *runner) step(ctx context.Context) {
	r.mu.Lock()
	s := r.server
	r.mu.Unlock()
	all := len(s.Zones)
	s.Zones = slices.DeleteFunc(slices.Clone(s.Zones), func(z Zone) bool { return r.m.version(Stored{s.Name, z.Name}) == nil })
	if len(s.Zones) == 0 {
		r.halt()
		r.set(Waiting, "no zone has contents")
		return
	}
	conf, err := r.render(s)
	if err != nil {
		r.fail(s, err)
		return
	}
	if r.running && conf != r.conf {
		r.running, r.next = false, time.Time{}
	}
	if !r.running {
		if p := r.m.ClockProblem(); p != "" && s.signed() {
			r.halt()
			r.set(Waiting, p)
			return
		}
		if time.Now().Before(r.next) {
			return
		}
		if err := r.start(ctx, s, conf); err != nil {
			if ctx.Err() == nil {
				r.fail(s, err)
			}
			return
		}
	} else {
		r.reload(ctx, s)
	}
	r.probe(s)
	if r.running {
		r.set(Answering, "")
		r.announce(s, len(s.Zones) == all)
	}
}

// render adds what else makes a new process necessary.
func (r *runner) render(s Server) (string, error) {
	conf, err := render(r.dir(), s)
	index := 0
	if s.Instance != "" && err == nil {
		// The process is bound to it, and not to whatever gets the same name later.
		i, e := net.InterfaceByName(vrf.Device(s.Instance))
		if err = e; e == nil {
			index = i.Index
		}
	}
	return conf + fmt.Sprintf("# instance %q %d, memory %d\n", s.Instance, index, s.Memory), err
}

func (r *runner) start(ctx context.Context, s Server, conf string) error {
	r.set(Starting, "")
	if err := errors.Join(r.m.Processes.StopDNS(s.Name), r.m.makeDir()); err != nil {
		return err
	}
	sent := map[string]string{}
	err := prepare(ctx, r.dir(), r.m.GID, conf, s, func(zone string) ([]byte, error) {
		v, text, err := r.m.store().read(Stored{s.Name, zone}, 0)
		sent[zone] = v.SHA256
		return forKnot(text), err
	})
	if err != nil {
		return err
	}
	if err := r.m.Processes.StartDNS(s.Name, s.Instance, s.Memory); err != nil {
		return err
	}
	r.running, r.conf, r.misses = true, conf, 0
	r.mu.Lock()
	r.zones = map[string]zoneState{}
	r.mu.Unlock()
	// It is ready as soon as it answers for all zones.
	deadline := time.Now().Add(startTime)
	for _, z := range s.Zones {
		for {
			until, err := ask(filepath.Join(r.dir(), askSocket), z.Name, len(z.Keys) > 0)
			if err == nil {
				r.setZone(z.Name, func(o *zoneState) { *o = zoneState{sent: sent[z.Name], loaded: sent[z.Name], until: until} })
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("zone %s: %w", z.Name, err)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	r.good = time.Now()
	r.m.Log.Info("DNS server has started", "server", s.Name, "zones", len(s.Zones))
	return nil
}

// reload gives Knot the contents that are new.
func (r *runner) reload(ctx context.Context, s Server) {
	for _, z := range s.Zones {
		key := Stored{s.Name, z.Name}
		if v := r.m.version(key); v == nil || v.SHA256 == r.zone(z.Name).sent {
			continue
		}
		v, text, err := r.m.store().read(key, 0)
		if err == nil {
			err = reload(ctx, r.dir(), r.m.GID, z.Name, forKnot(text))
		}
		if ctx.Err() != nil {
			return
		}
		var until time.Time
		if err == nil {
			until, err = ask(filepath.Join(r.dir(), askSocket), z.Name, len(z.Keys) > 0)
		}
		r.setZone(z.Name, func(o *zoneState) {
			if o.sent = v.SHA256; err != nil {
				o.problem = err.Error()
				return
			}
			*o = zoneState{sent: v.SHA256, loaded: v.SHA256, until: until}
		})
		if err != nil {
			r.m.Log.Error("zone keeps its old contents", "server", s.Name, "zone", z.Name, "error", err)
		}
	}
}

// probe asks for one zone after the other.
func (r *runner) probe(s Server) {
	z := s.Zones[r.turn%len(s.Zones)]
	r.turn++
	until, err := ask(filepath.Join(r.dir(), askSocket), z.Name, len(z.Keys) > 0)
	if err == nil {
		r.misses = 0
		r.setZone(z.Name, func(o *zoneState) { o.until = until })
		if time.Since(r.good) > maxPause {
			r.pause, r.proof = 0, 0
		}
		return
	}
	if r.misses++; r.misses >= maxMisses || errors.Is(err, errGone) {
		if r.m.outOfMemory(s.Name) {
			err = fmt.Errorf("it needed more memory than %d MB", s.Memory)
		}
		r.fail(s, fmt.Errorf("zone %s: %w", z.Name, err))
	}
}

// fail stops a server that does not work, and says when to try again.
func (r *runner) fail(s Server, err error) {
	r.halt()
	_ = os.RemoveAll(r.dir()) // there are keys in it
	r.pause = min(max(2*r.pause, minPause), maxPause)
	r.next, r.proof = time.Now().Add(r.pause), proof
	r.set(Failed, err.Error())
	r.mu.Lock()
	r.status.Failures++
	r.mu.Unlock()
	r.m.Log.Error("DNS server does not work", "server", s.Name, "error", err, "next_attempt", r.pause)
}

// halt removes the addresses, and then the server.
func (r *runner) halt() {
	if r.placed {
		if err := r.m.withdraw(r.name); err != nil {
			r.m.Log.Error("cannot remove the addresses of a DNS server", "server", r.name, "error", err)
			return // again with the next pulse
		}
		r.placed = false
		r.setAnnounced(false)
		r.m.Log.Warn("DNS server is no longer announced", "server", r.name)
	}
	if r.conf == "" {
		return
	}
	if err := r.m.Processes.StopDNS(r.name); err != nil {
		r.m.Log.Error("cannot stop a DNS server", "server", r.name, "error", err)
		return
	}
	r.running, r.conf = false, ""
	_ = os.RemoveAll(r.dir())
}

func (r *runner) setAnnounced(v bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status.Announced = v
}

// announce puts the service addresses in place. A new server needs the contents of all
// zones for that. One that is announced does not stop because a zone was added.
func (r *runner) announce(s Server, complete bool) {
	if len(s.Service) == 0 {
		if r.placed {
			if err := r.m.withdraw(s.Name); err != nil {
				r.set(Answering, err.Error())
				return
			}
			r.placed = false
			r.setAnnounced(false)
		}
		return
	}
	switch {
	case r.placed:
	case !complete:
		r.set(Answering, "not announced until all zones have contents")
		return
	case time.Since(r.good) < r.proof:
		r.set(Answering, "not announced until it has answered for a while")
		return
	}
	r.mu.Lock()
	done := r.status.Announced
	r.mu.Unlock()
	if done && r.turn%verify != 0 && r.placedAs == r.conf {
		return
	}
	if err := r.m.place(s); err != nil {
		r.set(Answering, "cannot announce it: "+err.Error())
		r.m.Log.Error("cannot announce a DNS server", "server", s.Name, "error", err)
		return
	}
	if !r.placed {
		r.m.Log.Info("DNS server is announced", "server", s.Name)
	}
	r.placed, r.placedAs = true, r.conf
	r.setAnnounced(true)
}
