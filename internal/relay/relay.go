// Package relay connects BIRD to BMP stations. BIRD (3.4) accepts the vrf
// option for BMP but does not use it, so it connects to a loopback address, and
// the relay goes on from the right instance. Stations in the default instance
// take the same way, so that the relay knows about all connections.
//
// The loopback address only accepts a connection while there is one to the
// station, so what BIRD says about the connection is true.
//
// On the way, messages get the route distinguisher of the instance that they
// are about. BIRD always sends 0.
package relay

import (
	"cmp"
	"context"
	"errors"
	"hash/fnv"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/supervise"
	"github.com/routedbits/axion/internal/vrf"
)

// Port is where BIRD connects to.
const Port = 11019

const (
	retryMin = 5 * time.Second
	retryMax = time.Minute
	// patience is how long the station waits for BIRD, which tries every few
	// seconds.
	patience = 2 * time.Minute
)

// Target is a station with what does not matter for the connection to it.
type Target struct {
	Station
	Host        string // as configured, a name or an address
	Monitor     []string
	BufferLimit int // MiB
}

// Station is one destination. Its address is missing as long as its name is unknown.
type Station struct {
	Name     string
	Instance string
	Address  netip.AddrPort
	Local    netip.Addr // the zero value for any
	Labels   Labels     // empty to pass messages on as they are
}

// Listen returns the loopback address for a station. It follows from all of
// its settings: after a change, BIRD can never end up at the old destination.
func (s Station) Listen() netip.Addr {
	h := fnv.New32a()
	for _, v := range []string{s.Name, s.Instance, s.Address.String(), s.Local.String(), string(s.Labels)} {
		_, _ = h.Write(append([]byte(v), 0))
	}
	n := h.Sum32()
	return netip.AddrFrom4([4]byte{127, byte(n>>16) | 0x80, byte(n >> 8), byte(n)})
}

// Relay runs the connections.
type Relay struct {
	Log *slog.Logger
	// Sessions returns the BGP sessions that BIRD has.
	Sessions func(context.Context) ([]Peer, error)
	Parts    *supervise.Supervisor

	mu      sync.Mutex
	running map[Station]*link
}

// Configure replaces the stations. Connections to those that stay are kept.
func (r *Relay) Configure(targets []Target) {
	r.mu.Lock()
	defer r.mu.Unlock()
	wanted := map[Station]Target{}
	for _, t := range targets {
		wanted[t.Station] = t
	}
	for s, l := range r.running {
		if _, ok := wanted[s]; !ok {
			l.stop()
			delete(r.running, s)
		}
	}
	for s, t := range wanted {
		if l := r.running[s]; l != nil {
			l.set(func() { l.target = t })
			continue
		}
		if r.running == nil {
			r.running = map[Station]*link{}
		}
		l := &link{target: t, state: Unresolved, since: time.Now()}
		r.running[s] = l
		l.stop = r.Parts.Go(context.Background(), supervise.Part{
			Name:       "bmp:" + s.Name,
			Help:       "Connection to a BMP collector",
			Interrupts: "the collector gets all routes again",
			Run:        supervise.Loop(func(ctx context.Context) { r.run(ctx, s, l) }),
		}).Stop
	}
}

// Reasons why a connection ends, in the words of users.
var (
	errStation = errors.New("closed by the collector")
	errRouter  = errors.New("closed by this router")
	// Either more than buffer-limit was waiting, or BIRD has started again. It does not tell.
	errSlow     = errors.New("closed by this router while data was waiting for the collector")
	errCleared  = errors.New("closed by a user")
	errSessions = errors.New("find the instance of a neighbor") // asks BIRD
	errNoBIRD   = errors.New("the routing daemon did not report anything")
	errMiddle   = errors.New("the routing daemon ended in the middle of a message")
	errLoopback = errors.New("this router cannot pass the reports on, see the log")
	errAddress  = errors.New("local-address is not an address of this router")
)

// ErrUnknown is returned for names that no station has.
var ErrUnknown = errors.New("there is no BMP collector with this name")

// ErrUnresolved is returned for stations that nobody can connect to yet.
var ErrUnresolved = errors.New("the name of this BMP collector is not known in DNS yet")

// Clear closes the connection to a station and connects again at once.
func (r *Relay) Clear(name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for s, l := range r.running {
		if s.Name == name {
			if !s.Address.IsValid() {
				return ErrUnresolved
			}
			l.set(func() {
				if l.again != nil {
					l.again(errCleared)
				}
			})
			return nil
		}
	}
	return ErrUnknown
}

func (r *Relay) run(ctx context.Context, s Station, l *link) {
	if !s.Address.IsValid() {
		<-ctx.Done() // its name becoming known makes another station of it
		return
	}
	log := r.Log.With("part", "bmp:"+s.Name, "instance", s.Instance)
	wait, failing := retryMin, false
	for ctx.Err() == nil {
		round, again := context.WithCancelCause(ctx)
		l.set(func() { l.again = again })
		begin := time.Now()
		err := r.connect(round, s, l, log, func() {
			log.Info("connected to the BMP collector")
			failing = false
		})
		if ctx.Err() != nil {
			again(nil)
			return
		}
		cleared := errors.Is(context.Cause(round), errCleared)
		if !cleared && !failing {
			log.Warn("no connection to the BMP collector", "error", err)
			failing = true
		}
		if cleared || time.Since(begin) > retryMax {
			wait = retryMin
		}
		if cleared {
			l.ended(err, time.Now())
		} else {
			l.ended(err, time.Now().Add(wait))
			select {
			case <-round.Done(): // also by Clear
			case <-time.After(wait):
			}
			if wait = min(2*wait, retryMax); errors.Is(context.Cause(round), errCleared) {
				wait = retryMin
			}
		}
		again(nil)
	}
}

// connect handles one connection until it ends, and tells why it did.
func (r *Relay) connect(ctx context.Context, s Station, l *link, log *slog.Logger, connected func()) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	l.set(func() { l.conn = nil }) // after a crash
	l.change(Connecting)
	d := outbound.DialerIn(vrf.Device(s.Instance))
	if s.Local.IsValid() {
		d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(s.Local, 0))
	}
	c, err := d.DialContext(ctx, "tcp", s.Address.String())
	if err != nil {
		if s.Local.IsValid() && errors.Is(err, unix.EADDRNOTAVAIL) {
			err = errAddress
		}
		return cmp.Or(context.Cause(ctx), plain(err))
	}
	station := c.(*net.TCPConn)
	defer func() { _ = station.Close() }()
	connected()
	l.set(func() { l.conn, l.failed = station, 0; l.connections++ })
	l.change(Starting)
	// Stations send nothing, so this returns when they are gone.
	supervise.Go("bmp", func() {
		_, err := io.Copy(io.Discard, station)
		cancel(cmp.Or(plain(err), errStation))
	})

	loopback, err := (&net.ListenConfig{}).Listen(ctx, "tcp", netip.AddrPortFrom(s.Listen(), Port).String())
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		log.Error("cannot listen for the routing daemon", "error", err)
		return errLoopback
	}
	defer func() { _ = loopback.Close() }()
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = loopback.Close()
		if err := context.Cause(ctx); errors.Is(err, errCleared) || errors.Is(err, errSlow) {
			_ = station.SetLinger(0) // the kernel would keep what waits, for each of these connections
		}
		_ = station.Close()
		close(closed)
	})
	defer func() {
		if !stop() {
			<-closed // the next round needs the address
		}
	}()
	_ = loopback.(*net.TCPListener).SetDeadline(time.Now().Add(patience))
	bird, err := loopback.Accept()
	if err != nil {
		return cmp.Or(context.Cause(ctx), errNoBIRD)
	}
	defer func() { _ = bird.Close() }()
	stopBird := context.AfterFunc(ctx, func() { _ = bird.Close() })
	defer stopBird()
	l.change(Connected)
	// BIRD has one connection at a time. That it comes again is the only sign that it gave up
	// this one while the station takes nothing: what it has sent before is still in the way.
	// Another program of this router could end the connection like this, but none does.
	_ = loopback.(*net.TCPListener).SetDeadline(time.Time{})
	supervise.Go("bmp", func() {
		if next, err := loopback.Accept(); err == nil {
			_ = next.Close()
			if _, queued, _ := transfer(station); queued > 0 {
				cancel(errSlow)
			}
			cancel(errRouter) // without effect after another reason
		}
	})
	if s.Labels == "" {
		_, err = io.Copy(station, bird)
	} else {
		labels := &labeler{rd: s.Labels.parse(), sessions: r.Sessions, log: log, known: map[Key]*label{}}
		err = labels.copy(ctx, station, bird)
	}
	return cmp.Or(context.Cause(ctx), plain(err), errRouter)
}

// Status tells about all stations, ordered by name.
func (r *Relay) Status() []Status {
	r.mu.Lock()
	links := make([]*link, 0, len(r.running))
	for _, l := range r.running {
		links = append(links, l)
	}
	r.mu.Unlock()
	out := make([]Status, 0, len(links))
	for _, l := range links {
		out = append(out, l.status())
	}
	slices.SortFunc(out, func(a, b Status) int { return strings.Compare(a.Name, b.Name) })
	return out
}
