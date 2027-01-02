package probe

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// Limits for several paths. Nothing that anybody on the way answers changes how
// much is sent.
const (
	MinPaths         = 2
	MaxPaths         = 32
	MaxPathCount     = 1000
	maxPathTime      = time.Hour
	defaultPathCount = 60
	defaultPathHops  = 30

	flowGap = 20 * time.Millisecond // between any two packets, at least
	// Routers answer only some packets each second. So the search for the hops is done
	// for one flow after the other, each at least so much later.
	hopGap = 500 * time.Millisecond
	// hopTries is how often a hop is asked that does not answer.
	hopTries = 3
	// beyond is how many silent hops are tried behind the last one that answers.
	beyond = 5
	// flowTimeout is shorter than the time after which a destination repeats its answer
	// to a TCP SYN. The repeated one would hide that the first was lost. It is also the
	// shortest interval, so that a flow never has two packets on the way to the destination:
	// the reset of a closed port ends the connection for the router's own firewall, which
	// would drop the answer to the second one.
	flowTimeout = time.Second

	// DefaultPort is the destination of flows. Most firewalls let it through.
	DefaultPort = 443

	// maxProbes is more than a flow ever sends.
	maxProbes = MaxPathCount + hopTries*MaxHops
)

// validateFlows checks the options for several paths and fills in defaults.
func (o *Options) validateFlows() error {
	o.Count, o.Hops, o.Timeout, o.Port = cmp.Or(o.Count, defaultPathCount), cmp.Or(o.Hops, defaultPathHops), flowTimeout, cmp.Or(o.Port, DefaultPort)
	switch {
	case o.Paths < MinPaths || o.Paths > MaxPaths:
		return fmt.Errorf("the number of paths must be from %d to %d", MinPaths, MaxPaths)
	case o.Port < 0 || o.Port > 65535:
		return errors.New("the port must be from 1 to 65535")
	case o.Count > MaxPathCount:
		return fmt.Errorf("the count must be at most %d with several paths", MaxPathCount)
	case o.Interval < flowTimeout:
		return fmt.Errorf("the interval must be at least %s with several paths", flowTimeout)
	case o.Interval > maxPathTime/time.Duration(max(o.Count, 1)):
		return fmt.Errorf("count and interval must not add up to more than %s with several paths", maxPathTime)
	}
	return nil
}

// flowAnswer is a received packet that belongs to a probe of a flow.
type flowAnswer struct {
	flow   int
	n      uint32
	newest bool // it repeats the number of an older probe
	at     time.Time
	Result
}

// flowTransport sends probes that keep to one path for each flow. Flows count from 0.
type flowTransport interface {
	// send sends the probe n of a flow. A distance of zero stands for the default.
	send(flow int, n uint32, ttl int) error
	answers() <-chan flowAnswer
	sourcePort(flow int) int
	close()
}

type flowProbe struct {
	flow int
	n    uint32
}

// flowRun is a test of several paths: first it looks for the hops of each flow, then
// it sends the same number of packets to the destination in each.
type flowRun struct {
	o       Options
	t       flowTransport
	emit    func(Result) error
	pending map[flowProbe]sent
	flows   []flowState
}

type flowState struct {
	next     uint32
	answered [MaxHops + 1]bool // by distance
	far, end int               // the last hop that answered, and where the path ends; 0 while unknown
}

var errStopped = errors.New("stopped")

func runFlows(ctx context.Context, o Options, t flowTransport, emit func(Result) error) error {
	defer t.close()
	r := &flowRun{o: o, t: t, emit: emit, pending: map[flowProbe]sent{}, flows: make([]flowState, o.Paths)}
	err := r.discover(ctx)
	if err == nil {
		err = r.measure(ctx)
	}
	if errors.Is(err, errStopped) {
		return nil
	}
	return err
}

func (r *flowRun) discover(ctx context.Context) error {
	for try := 1; try <= hopTries; try++ {
		for flow := range r.flows {
			f, next := &r.flows[flow], time.Now().Add(hopGap)
			asked := false
			for hop := 1; hop <= r.limit(f, try); hop++ {
				if f.answered[hop] {
					continue
				}
				asked = true
				if err := r.send(ctx, flow, hop, try, flowGap); err != nil {
					return err
				}
			}
			if asked {
				if err := r.wait(ctx, next); err != nil {
					return err
				}
			}
		}
		if err := r.settle(ctx); err != nil {
			return err
		}
	}
	return nil
}

// limit is how far to look for hops of a flow. It can change with each answer.
func (r *flowRun) limit(f *flowState, try int) int {
	if f.end > 0 {
		return f.end
	}
	end, far := 0, 0 // of any flow
	for _, x := range r.flows {
		end, far = max(end, x.end), max(far, x.far)
	}
	limit := r.o.Hops
	switch {
	case try > 1:
		limit = max(end, f.far)
	case end > 0 && f.far < end:
		limit = end // as long as the others, as far as is known
	case end > 0:
		limit = f.far + beyond
	case far > 0:
		limit = far + beyond
	}
	return min(limit, r.o.Hops)
}

func (r *flowRun) measure(ctx context.Context) error {
	for i := range r.o.Count * r.o.Paths {
		if err := r.send(ctx, i%r.o.Paths, 0, i/r.o.Paths+1, r.o.Interval/time.Duration(r.o.Paths)); err != nil {
			return err
		}
	}
	return r.settle(ctx)
}

// send sends a probe and handles answers until the next one is due. The gap counts from
// this one: if nobody reads the results for a while, all others are sent later.
func (r *flowRun) send(ctx context.Context, flow, hop, round int, gap time.Duration) error {
	if ctx.Err() != nil {
		return errStopped
	}
	f := &r.flows[flow]
	n := f.next
	f.next++
	p := sent{round, hop, time.Now()}
	if err := r.t.send(flow, n, hop); err != nil {
		if err := r.report(flow, p, Result{Kind: Failed, Detail: err.Error()}); err != nil {
			return err
		}
	} else {
		r.pending[flowProbe{flow, n}] = p
	}
	return r.wait(ctx, p.at.Add(gap))
}

func (r *flowRun) report(flow int, p sent, x Result) error {
	x.Round, x.Hop, x.Flow, x.SourcePort = p.round, p.hop, flow+1, r.t.sourcePort(flow)
	return r.emit(x)
}

// settle waits until all probes are answered or lost.
func (r *flowRun) settle(ctx context.Context) error {
	for len(r.pending) > 0 {
		if err := r.wait(ctx, time.Now().Add(flowGap)); err != nil {
			return err
		}
	}
	return nil
}

// wait handles answers, and probes that got none, until a time.
func (r *flowRun) wait(ctx context.Context, until time.Time) error {
	for {
		if err := r.expire(); err != nil {
			return err
		}
		left := time.Until(until)
		if left <= 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return errStopped
		case a := <-r.t.answers():
			if err := r.answer(a); err != nil {
				return err
			}
		case <-time.After(min(left, flowGap)):
		}
	}
}

// expire reports the probes that got no answer in time.
func (r *flowRun) expire() error {
	for key, p := range r.pending {
		if time.Since(p.at) <= r.o.Timeout {
			continue
		}
		// Somebody was slow to read the results, and the answer waits since then.
		for len(r.t.answers()) > 0 {
			if err := r.answer(<-r.t.answers()); err != nil {
				return err
			}
		}
		if _, still := r.pending[key]; !still {
			continue
		}
		delete(r.pending, key)
		if err := r.report(key.flow, p, Result{Kind: Timeout}); err != nil {
			return err
		}
	}
	return nil
}

func (r *flowRun) answer(a flowAnswer) error {
	f := &r.flows[a.flow]
	if a.newest {
		a.n = f.next - 1
	}
	key := flowProbe{a.flow, a.n}
	p, known := r.pending[key]
	if !known || a.at.Sub(p.at) > r.o.Timeout || a.newest && p.hop > 0 {
		return nil // a duplicate, too late, or for any of several hops
	}
	delete(r.pending, key)
	x := a.Result
	if x.isFrom(r.o.Target) {
		x.Kind = Reply // also if it refuses with ICMP instead of a reset
	}
	x.RTT = float64(a.at.Sub(p.at).Microseconds()) / 1000
	if p.hop > 0 {
		f.answered[p.hop], f.far = true, max(f.far, p.hop)
		if x.Kind != Exceeded && (f.end == 0 || p.hop < f.end) {
			f.end = p.hop
		}
	}
	return r.report(a.flow, p, x)
}

// Flow is what is known about one of several paths.
type Flow struct {
	Number     int
	SourcePort int
	Stats      Stats  // of packets to the destination
	Refused    string // why one of them was refused on the way, and by whom

	hops         []netip.Addr
	replied, end int // the distance of the destination, or of a router that refuses
}

// Path returns the hops before the destination. Those that did not answer are invalid.
func (f *Flow) Path() []netip.Addr {
	n := len(f.hops)
	switch {
	case f.replied > 0:
		return f.hops[:min(n, f.replied-1)]
	case f.end > 0:
		return f.hops[:min(n, f.end)]
	}
	for n > 0 && !f.hops[n-1].IsValid() {
		n--
	}
	return f.hops[:n]
}

// Flows collects the results of several paths.
type Flows struct {
	flows   []*Flow
	reached bool
}

// Add takes a result into account.
func (l *Flows) Add(r Result) {
	if r.Flow < 1 || r.Flow > MaxPaths || r.Hop > MaxHops {
		return
	}
	for len(l.flows) < r.Flow {
		l.flows = append(l.flows, &Flow{Number: len(l.flows) + 1})
	}
	f := l.flows[r.Flow-1]
	f.SourcePort = r.SourcePort
	l.reached = l.reached || r.Kind == Reply
	if r.Hop < 1 {
		f.Stats.Add(r)
		if r.Kind != Reply && r.Detail != "" {
			f.Refused = r.Detail
			if r.From.IsValid() {
				f.Refused += " from " + r.From.String()
			}
		}
		return
	}
	for len(f.hops) < r.Hop {
		f.hops = append(f.hops, netip.Addr{})
	}
	switch r.Kind {
	case Reply:
		if f.replied == 0 || r.Hop < f.replied {
			f.replied = r.Hop
		}
	case Unreachable:
		if f.end == 0 || r.Hop < f.end {
			f.end = r.Hop
		}
		f.hops[r.Hop-1] = r.From
	case Exceeded:
		f.hops[r.Hop-1] = r.From
	}
}

// All returns the flows in their order.
func (l *Flows) All() []*Flow { return l.flows }

// Reached tells whether the destination has answered anything. If not, nothing is known
// about loss.
func (l *Flows) Reached() bool { return l.reached }

// SharedHop is a router at a distance, and what has become of the packets to the
// destination of all flows that go through it.
type SharedHop struct {
	Hop            int
	Address        netip.Addr // invalid if it did not answer
	Flows          []int
	Lossy          int // how many of these flows have lost packets
	Sent, Received int
}

// Loss is the share of packets that got no answer from the destination, in percent.
func (h SharedHop) Loss() float64 {
	s := Stats{Sent: h.Sent, Received: h.Received}
	return s.Loss()
}

// Hops returns the hops of all flows by distance.
func (l *Flows) Hops() []SharedHop {
	var out []SharedHop
	for _, f := range l.flows {
		for i, a := range f.Path() {
			at := slices.IndexFunc(out, func(h SharedHop) bool { return h.Hop == i+1 && h.Address == a })
			if at < 0 {
				at = len(out)
				out = append(out, SharedHop{Hop: i + 1, Address: a})
			}
			h := &out[at]
			h.Flows = append(h.Flows, f.Number)
			h.Sent, h.Received = h.Sent+f.Stats.Sent, h.Received+f.Stats.Received
			if f.Stats.Received < f.Stats.Sent {
				h.Lossy++
			}
		}
	}
	slices.SortStableFunc(out, func(a, b SharedHop) int { return cmp.Compare(a.Hop, b.Hop) })
	return out
}
