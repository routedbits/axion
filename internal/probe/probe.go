// Package probe finds out how packets reach a destination, with ICMP echo
// requests. Ping, traceroute and mtr are the same procedure with different
// options and different views of the results. To test several paths, it uses
// TCP, because routers that share traffic choose a path by the ports. UDP would have them as
// well, but many destinations answer only about one such packet per second, which looks like loss.
package probe

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// Options say what to send.
type Options struct {
	Target netip.Addr
	Source netip.Addr // optional
	Device string     // optional, to bind to
	// Hops is the largest distance to examine. Zero examines only the
	// destination.
	Hops     int
	Count    int // rounds, zero for no limit
	Interval time.Duration
	Timeout  time.Duration
	// Size is that of the payload in bytes. With Hops it is at least MinTraceSize.
	Size int
	DF   bool // do not fragment

	// Paths sends packets in that many flows, each of which keeps to one path: first a few
	// to find the hops, then Count to the destination. Results have the number of the flow.
	Paths int
	// Port is the TCP port for Paths, DefaultPort if it is 0.
	Port int

	search bool // for the path MTU
}

// Limits of the options.
const (
	MaxHops = 64
	MaxSize = 9000 - 28
	// MinTraceSize is the payload that keeps all probes on the same path.
	MinTraceSize = 2
	MinInterval  = 100 * time.Millisecond
	probeGap     = 10 * time.Millisecond // between the hops of a round
)

// Validate checks the options and fills in defaults.
func (o *Options) Validate() error {
	if o.Interval == 0 {
		o.Interval = time.Second
	}
	if o.Port != 0 && o.Paths == 0 {
		return errors.New("a port needs a number of paths")
	}
	if o.Paths != 0 {
		if err := o.validateFlows(); err != nil {
			return err
		}
	}
	if o.Timeout == 0 {
		o.Timeout = 2 * time.Second
	}
	if o.Hops > 0 && o.Size >= 0 {
		o.Size = max(o.Size, MinTraceSize)
	}
	switch {
	case !o.Target.IsValid() || o.Target.IsUnspecified() || o.Target.IsMulticast():
		return fmt.Errorf("%s cannot be probed", o.Target)
	case o.Source.IsValid() && o.Source.Is4() != o.Target.Is4():
		return errors.New("source and target are of different address families")
	case o.Hops < 0 || o.Hops > MaxHops:
		return fmt.Errorf("the number of hops must be at most %d", MaxHops)
	case o.Count < 0:
		return errors.New("the count cannot be negative")
	case o.Interval < MinInterval:
		return fmt.Errorf("the interval must be at least %s", MinInterval)
	case o.Timeout < MinInterval || o.Timeout > time.Minute:
		return errors.New("the timeout must be between 100ms and 1m")
	case o.Size < 0 || o.Size > MaxSize:
		return fmt.Errorf("the size must be at most %d", MaxSize)
	}
	return nil
}

// Kinds of results.
const (
	Reply       = "reply" // from the destination
	Exceeded    = "ttl-exceeded"
	Unreachable = "unreachable"
	Timeout     = "timeout"
	Failed      = "failed" // could not be sent
)

// Result is the outcome of one probe.
type Result struct {
	// Flow counts from 1 if several paths are tested, each with a source port.
	Flow       int `json:"flow,omitempty"`
	SourcePort int `json:"source_port,omitempty"`
	// Round counts from 1. In a search for the path MTU, it counts the probes of this size.
	Round  int        `json:"round"`
	Hop    int        `json:"hop"` // 0 when only the destination is examined
	Kind   string     `json:"kind"`
	From   netip.Addr `json:"from,omitzero"`
	RTT    float64    `json:"rtt_ms,omitempty"`
	TTL    int        `json:"ttl,omitempty"` // of the answer
	Bytes  int        `json:"bytes,omitempty"`
	Size   int        `json:"size,omitempty"` // of the packet sent, only in a search for the path MTU
	Detail string     `json:"detail,omitempty"`
	MTU    int        `json:"mtu,omitempty"` // of the hop that could not forward
	MPLS   []int      `json:"mpls_labels,omitempty"`
}

// tooBig tells whether a router could not forward the probe because of its size.
func (r Result) tooBig() bool { return r.Kind == Unreachable && r.Detail == packetTooBig }

// answer is a received packet that belongs to a probe.
type answer struct {
	seq uint16
	at  time.Time
	Result
}

// transport sends probes and delivers answers. It is replaced in tests.
type transport interface {
	// send takes the size of the payload. A distance of zero stands for the default.
	send(seq uint16, ttl, size int) error
	answers() <-chan answer
	close()
}

type sent struct {
	round, hop int
	at         time.Time
}

// Run sends probes and reports the result of each, until all are done or ctx
// ends. It stops if emit fails.
func Run(ctx context.Context, o Options, emit func(Result) error) error {
	if err := o.Validate(); err != nil {
		return err
	}
	if o.Paths > 0 {
		t, err := openFlows(o)
		if err != nil {
			return err
		}
		return runFlows(ctx, o, t, emit)
	}
	t, err := open(o)
	if err != nil {
		return err
	}
	return run(ctx, o, t, emit)
}

func run(ctx context.Context, o Options, t transport, emit func(Result) error) error {
	defer t.close()
	pending := map[uint16]sent{}
	var seq uint16
	round, hop := 1, min(1, o.Hops)
	last := max(o.Hops, 0) // the farthest hop that is still of interest
	var began time.Time    // the latest round
	next := time.NewTimer(0)
	defer next.Stop()
	expire := time.NewTicker(20 * time.Millisecond)
	defer expire.Stop()
	finished, replied := false, false
	take := func(a answer) error {
		p, known := pending[a.seq]
		if !known || a.at.Sub(p.at) > o.Timeout {
			return nil // too late, or a duplicate
		}
		delete(pending, a.seq)
		r := a.Result
		r.Round, r.Hop, r.RTT = p.round, p.hop, float64(a.at.Sub(p.at).Microseconds())/1000
		switch {
		case p.hop == 0:
		case r.isFrom(o.Target) && (!replied || p.hop < last):
			last, replied = p.hop, true // nothing is behind it
		case r.Kind == Unreachable && !replied:
			last = min(last, p.hop)
		case r.Kind == Exceeded && p.hop == last: // the path has changed and goes on
			last, replied = o.Hops, false
		}
		return emit(r)
	}

	for !finished || len(pending) > 0 {
		select {
		case <-ctx.Done():
			return nil
		case <-next.C:
			seq++
			p := sent{round, hop, time.Now()}
			pending[seq] = p
			err := t.send(seq, hop, o.Size)
			if hop <= 1 {
				began = p.at
			}
			if hop++; hop <= last {
				next.Reset(probeGap)
			} else {
				round, hop = round+1, min(1, o.Hops)
				if finished = o.Count > 0 && round > o.Count; !finished {
					// Not counted from the start: if nobody reads the results for a while,
					// the rounds that were missed must not follow all at once.
					next.Reset(time.Until(began.Add(o.Interval)))
				}
			}
			if err != nil {
				delete(pending, seq)
				if err := emit(Result{Round: p.round, Hop: p.hop, Kind: Failed, Detail: err.Error()}); err != nil {
					return err
				}
			}
		case a, ok := <-t.answers():
			if !ok {
				return errors.New("the socket was closed")
			}
			if err := take(a); err != nil {
				return err
			}
		case <-expire.C:
			for key, p := range pending {
				if time.Since(p.at) <= o.Timeout {
					continue
				}
				// Somebody was slow to read the results, and the answer waits since then.
				for len(t.answers()) > 0 {
					if err := take(<-t.answers()); err != nil {
						return err
					}
				}
				if _, still := pending[key]; !still {
					continue
				}
				delete(pending, key)
				if err := emit(Result{Round: p.round, Hop: p.hop, Kind: Timeout}); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
