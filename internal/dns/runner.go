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
	pulse    = time.Second // between two looks at a server
	hurry    = 50 * time.Millisecond
	minPause = time.Second // until the next attempt after a failure
	maxPause = time.Minute
	// maxMisses is how often in a row a zone may be wrong until the server counts as broken.
	maxMisses = 3
	// maxSilent is the same for no answer at all. Nobody outside can cause that for long,
	// but a machine with too much work can for a while. It gets no better if this router
	// gives up, and the next one has to do the same work.
	maxSilent = 10
	// grace is how long the addresses stay in place while a server starts again.
	grace = 3 * time.Second
	// patient is the same for a server that runs while a new daemon finds it. Its addresses
	// are in place because it had all zones.
	patient = maxSilent * time.Second
	// proof is how long a server has to work after a failure before its addresses come
	// back, so that routes do not flap.
	proof = 10 * time.Second
	// verify is how many pulses pass until the interface is looked at again.
	verify = 10
)

// runner looks after one server. Nothing in it waits for Knot for longer than a second, so
// it always notices when the configuration changes or the server ends.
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
	up      bool // all zones have been loaded since the start
	conf    string
	began   time.Time // the start, or when this daemon found it
	grace   time.Duration
	adopted time.Time // when a server was started that an earlier daemon has left
	silent  int
	pause   time.Duration
	next    time.Time // start
	good    time.Time // since when it works
	proof   time.Duration
	turn    int
	loading *loading
	placed  bool // the service addresses
	// placedAs is the configuration when that was last done.
	placedAs string
}

type zoneState struct {
	sent    string        // checksum of what it was started with
	limit   time.Duration // for loading that
	loaded  string        // checksum of what it has
	until   time.Time
	problem string
	misses  int
	// After contents that it did not take.
	pause time.Duration
	next  time.Time
}

// loading is a zone that gets new contents meanwhile.
type loading struct {
	zone, sum string
	cancel    context.CancelFunc
	done      chan error
}

func (r *runner) dir() string { return filepath.Join(r.m.Dir, r.name) }

func (r *runner) socket() string { return filepath.Join(r.dir(), knotSocket) }

// run works until ctx ends. The server goes on.
func (r *runner) run(ctx context.Context) {
	r.adopt()
	defer r.stopLoading()
	for ctx.Err() == nil {
		r.step(ctx)
		wait := pulse
		if r.running && !r.up && time.Since(r.began) < 5*time.Second {
			wait = hurry // most servers are ready soon
		}
		var loaded chan error
		if r.loading != nil {
			loaded = r.loading.done
		}
		select {
		case <-ctx.Done():
		case <-r.wake:
		case err := <-loaded:
			r.finishLoading(err)
		case <-time.After(wait):
		}
	}
}

// adopt finds out what an earlier daemon has left.
func (r *runner) adopt() {
	r.mu.Lock()
	r.zones = map[string]zoneState{} // everything is loaded again
	r.mu.Unlock()
	l, _ := r.m.Processes.RunningDNS()
	file := filepath.Join(r.dir(), confFile)
	b, err := os.ReadFile(file)
	r.running, r.conf = err == nil && slices.Contains(l, r.name), string(b)
	// It may still load its zones. So it has to show what it has before it is announced, and
	// it has all the time for that again.
	r.up, r.silent, r.began, r.grace = false, 0, time.Now(), patient
	if i, err := os.Stat(file); err == nil && r.running {
		r.adopted = i.ModTime()
		r.set(Starting, "")
	}
	link, err := r.m.link(Device(r.name))
	r.placed = err == nil && link != nil
	r.setAnnounced(r.placed)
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

// again makes the runner try contents at once that the server did not take.
func (r *runner) again(zone string) {
	r.setZone(zone, func(z *zoneState) { z.pause, z.next = 0, time.Time{} })
	poke(r.wake)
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
	}
	err = r.probe(ctx, s)
	switch {
	case ctx.Err() != nil:
	case err != nil:
		r.fail(s, err)
	case r.up:
		r.set(Answering, "")
		r.load(ctx, s)
		r.announce(s, len(s.Zones) == all)
	case r.placed && time.Since(r.began) > r.grace:
		r.withdraw()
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

// start starts the process. It loads and signs the zones on its own.
func (r *runner) start(ctx context.Context, s Server, conf string) error {
	r.stopLoading()
	r.set(Starting, "")
	if err := r.m.Processes.PrepareDNS(s.Name); err != nil {
		return err
	}
	r.adopted, r.grace = time.Time{}, grace
	zones := map[string]zoneState{}
	// They share the processor.
	var limit time.Duration
	err := prepare(ctx, r.dir(), conf, s, func(zone string) ([]byte, error) {
		v, text, err := r.m.store().read(Stored{s.Name, zone}, 0)
		limit += patience(s, zone, text)
		zones[zone] = zoneState{sent: v.SHA256}
		return forKnot(text), err
	})
	if err != nil {
		return err
	}
	if err := r.m.Processes.StartDNS(s.Name, s.Instance, s.Memory); err != nil {
		return err
	}
	for name, z := range zones {
		z.limit = limit
		zones[name] = z
	}
	r.running, r.up, r.conf, r.silent, r.began = true, false, conf, 0, time.Now()
	r.mu.Lock()
	r.zones = zones
	r.mu.Unlock()
	return nil
}

// patience returns how long loading contents may take on a slow machine.
func patience(s Server, zone, text string) time.Duration {
	i := slices.IndexFunc(s.Zones, func(z Zone) bool { return z.Name == zone })
	n, err := check(zone, text)
	if i < 0 || err != nil {
		return loadTime
	}
	_, t := s.Zones[i].cost(n)
	return t
}

// allow sets how long a server may take that this daemon has not started.
func (r *runner) allow(s Server) (limit time.Duration) {
	for _, z := range s.Zones {
		if _, text, err := r.m.store().read(Stored{s.Name, z.Name}, 0); err == nil {
			limit += patience(s, z.Name, text)
		}
	}
	limit = max(limit, loadTime)
	for _, z := range s.Zones {
		r.setZone(z.Name, func(o *zoneState) { o.limit = limit })
	}
	return limit
}

// probe looks at all zones. An error means that the server has to be started again.
func (r *runner) probe(ctx context.Context, s Server) error {
	missing := false
	for _, z := range s.Zones {
		until, err := look(ctx, r.socket(), z.Name, len(z.Keys) > 0)
		if errors.Is(err, errGone) || errors.Is(err, errSilent) {
			return r.noAnswer(s, err)
		}
		r.silent = 0
		have := r.zone(z.Name)
		if err == nil {
			r.setZone(z.Name, func(o *zoneState) {
				o.until, o.misses = until, 0
				if !r.up {
					o.loaded = o.sent
				}
			})
			continue
		}
		if !r.up && have.loaded == "" {
			if have.limit == 0 {
				have.limit = r.allow(s)
			}
			r.adopted = time.Time{} // it has not answered before
			if missing = true; time.Since(r.began) > have.limit {
				return fmt.Errorf("zone %s: not loaded after %v: %w", z.Name, have.limit.Round(time.Second), err)
			}
			continue
		}
		if have.misses++; have.misses >= maxMisses {
			return fmt.Errorf("zone %s: %w", z.Name, err)
		}
		r.setZone(z.Name, func(o *zoneState) { o.misses = have.misses })
	}
	if !r.up && !missing {
		r.up, r.good = true, time.Now()
		r.set(Answering, "")
		if !r.adopted.IsZero() {
			r.mu.Lock()
			r.status.Since = r.adopted
			r.mu.Unlock()
		} else {
			r.m.Log.Info("DNS server has started", "server", s.Name, "zones", len(s.Zones))
		}
	}
	if r.up && time.Since(r.good) > maxPause {
		r.pause, r.proof = 0, 0
	}
	return nil
}

// noAnswer decides whether a server still has a chance that does not answer us.
func (r *runner) noAnswer(s Server, err error) error {
	if l, e := r.m.Processes.RunningDNS(); e == nil && !slices.Contains(l, s.Name) {
		if r.m.outOfMemory(s.Name) {
			return fmt.Errorf("it needed more memory than %d MB", s.Memory)
		}
		return errors.New("it has ended by itself")
	}
	if !r.up {
		if time.Since(r.began) > loadTime {
			return err
		}
		return nil
	}
	if r.silent++; r.silent >= maxSilent {
		return err
	}
	return nil
}

// load gives Knot the contents that are new, one zone at a time: that needs memory for both.
func (r *runner) load(ctx context.Context, s Server) {
	if r.loading != nil {
		return
	}
	for _, z := range s.Zones {
		have, v := r.zone(z.Name), r.m.version(Stored{s.Name, z.Name})
		if v == nil || v.SHA256 == have.loaded || time.Now().Before(have.next) {
			continue
		}
		v2, text, err := r.m.store().read(Stored{s.Name, z.Name}, 0)
		if err == nil {
			err = write(r.dir(), z.Name, forKnot(text))
		}
		ctx, cancel := context.WithCancel(ctx)
		r.loading = &loading{z.Name, v2.SHA256, cancel, make(chan error, 1)}
		if err != nil {
			r.finishLoading(err)
			return
		}
		done, limit := r.loading.done, patience(s, z.Name, text)
		supervise.Go("dns", func() {
			err := errors.New("internal error, see the log") // if this panics
			defer func() { done <- err }()
			err = load(ctx, r.socket(), z.Name, limit)
		})
		return
	}
}

func (r *runner) finishLoading(err error) {
	l := r.loading
	l.cancel()
	r.loading = nil
	r.setZone(l.zone, func(z *zoneState) {
		if err == nil {
			z.loaded, z.problem, z.pause = l.sum, "", 0
			return
		}
		z.problem = err.Error()
		z.pause = min(max(2*z.pause, minPause), maxPause)
		z.next = time.Now().Add(z.pause)
	})
	if err != nil {
		r.m.Log.Error("zone keeps its old contents", "server", r.name, "zone", l.zone, "error", err, "next_attempt", r.zone(l.zone).pause)
	}
}

// stopLoading gives up, and waits for that.
func (r *runner) stopLoading() {
	if r.loading != nil {
		r.loading.cancel()
		<-r.loading.done
		r.loading = nil
	}
}

// fail stops a server that does not work, and says when to try again.
func (r *runner) fail(s Server, err error) {
	r.halt()
	r.pause = min(max(2*r.pause, minPause), maxPause)
	r.next, r.proof = time.Now().Add(r.pause), proof
	r.set(Failed, err.Error())
	r.mu.Lock()
	r.status.Failures++
	r.mu.Unlock()
	r.m.Log.Error("DNS server does not work", "server", s.Name, "error", err, "next_attempt", r.pause)
}

// withdraw removes the addresses.
func (r *runner) withdraw() bool {
	if !r.placed {
		return true
	}
	if err := r.m.withdraw(r.name); err != nil {
		r.m.Log.Error("cannot remove the addresses of a DNS server", "server", r.name, "error", err)
		return false
	}
	r.placed = false
	r.setAnnounced(false)
	r.m.Log.Warn("DNS server is no longer announced", "server", r.name)
	return true
}

// halt removes the addresses, and then the server with its directory.
func (r *runner) halt() {
	r.stopLoading()
	if !r.withdraw() {
		return // again with the next pulse
	}
	if _, err := os.Lstat(r.dir()); r.conf == "" && err != nil {
		return
	}
	if err := r.m.Processes.StopDNS(r.name); err != nil {
		r.m.Log.Error("cannot stop a DNS server", "server", r.name, "error", err)
		return
	}
	r.running, r.up, r.conf = false, false, ""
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
		r.withdraw()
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
	if r.turn++; done && r.turn%verify != 0 && r.placedAs == r.conf {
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
