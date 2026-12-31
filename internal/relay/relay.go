// Package relay connects BIRD to BMP stations in routing instances. BIRD
// (3.4) accepts the vrf option for BMP but does not use it, so it connects to
// a loopback address, and the relay goes on from the right instance.
//
// The loopback address only accepts a connection while there is one to the
// station, so what BIRD says about the connection is true.
//
// On the way, messages get the route distinguisher of the instance that they
// are about. BIRD always sends 0.
package relay

import (
	"context"
	"hash/fnv"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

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

// Station is one destination.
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
	running map[Station]func() // stops it and waits
}

// Configure replaces the stations. Connections to those that stay are kept.
func (r *Relay) Configure(stations []Station) {
	r.mu.Lock()
	defer r.mu.Unlock()
	wanted := map[Station]bool{}
	for _, s := range stations {
		wanted[s] = true
	}
	for s, stop := range r.running {
		if !wanted[s] {
			stop()
			delete(r.running, s)
		}
	}
	for s := range wanted {
		if r.running[s] != nil {
			continue
		}
		if r.running == nil {
			r.running = map[Station]func(){}
		}
		r.running[s] = r.Parts.Go(context.Background(), supervise.Part{
			Name:       "bmp:" + s.Name,
			Help:       "Connection to a BMP station",
			Interrupts: "the station gets all routes again",
			Run:        supervise.Loop(func(ctx context.Context) { r.run(ctx, s) }),
		}).Stop
	}
}

func (r *Relay) run(ctx context.Context, s Station) {
	log := r.Log.With("part", "bmp:"+s.Name, "instance", s.Instance)
	wait, failing := retryMin, false
	for ctx.Err() == nil {
		begin := time.Now()
		err := r.connect(ctx, s, log, func() {
			log.Info("connected to the BMP station")
			failing = false
		})
		if ctx.Err() != nil {
			return
		}
		if err != nil && !failing {
			log.Warn("no connection to the BMP station", "error", err)
			failing = true
		}
		if time.Since(begin) > retryMax {
			wait = retryMin
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
		wait = min(2*wait, retryMax)
	}
}

// connect handles one connection until it ends.
func (r *Relay) connect(ctx context.Context, s Station, log *slog.Logger, connected func()) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	d := outbound.DialerIn(vrf.Device(s.Instance))
	if s.Local.IsValid() {
		d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(s.Local, 0))
	}
	station, err := d.DialContext(ctx, "tcp", s.Address.String())
	if err != nil {
		return err
	}
	defer func() { _ = station.Close() }()
	connected()
	// Stations send nothing, so this returns when they are gone.
	supervise.Go("bmp", func() { defer cancel(); _, _ = io.Copy(io.Discard, station) })

	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", netip.AddrPortFrom(s.Listen(), Port).String())
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = l.Close(); _ = station.Close() })
	defer stop()
	_ = l.(*net.TCPListener).SetDeadline(time.Now().Add(patience))
	bird, err := l.Accept()
	_ = l.Close()
	if err != nil {
		return err
	}
	defer func() { _ = bird.Close() }()
	stopBird := context.AfterFunc(ctx, func() { _ = bird.Close() })
	defer stopBird()
	if s.Labels == "" {
		_, err = io.Copy(station, bird)
		return err
	}
	labels := &labeler{rd: s.Labels.parse(), sessions: r.Sessions, log: log, known: map[Key]*label{}}
	return labels.copy(ctx, station, bird)
}
