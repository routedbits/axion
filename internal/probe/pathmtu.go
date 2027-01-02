package probe

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// PathMTU is the result of a search for the largest packet that reaches a
// destination. Sizes are those of IP packets with all headers, like the MTU of
// an interface.
type PathMTU struct {
	Reached bool `json:"reached"`       // whether the destination has answered at all
	MTU     int  `json:"mtu,omitempty"` // the largest size that was answered
	// TooLarge is the smallest size above it that was tried without success.
	TooLarge     int     `json:"too_large,omitempty"`
	Interface    string  `json:"interface"` // through which the packets leave
	InterfaceMTU int     `json:"interface_mtu"`
	Limits       []Limit `json:"limits"` // what routers have reported, true or not, up to 8
	// Complete is false if the time was over, or the destination stopped answering,
	// before the two sizes met.
	Complete bool `json:"complete"`
}

// Limit is what a router has reported about the link behind it.
type Limit struct {
	From netip.Addr `json:"from"`
	MTU  int        `json:"mtu,omitempty"` // old routers do not say it
}

const (
	searchTime = 30 * time.Second
	maxLimits  = 8 // reports to believe, as they could be wrong one after the other
	// A size counts as too large after so many probes without an answer. The
	// final one gets as many again, farther apart.
	searchTries = 3
	searchGap   = 100 * time.Millisecond
	confirmGap  = 2 * searchGap
	// If answers are missing that had to come, the probes are repeated so often, and
	// more slowly: some destinations answer only once per second.
	searchRounds = 5
	longestGap   = 1200 * time.Millisecond

	smallestSize = 100
	largestSize  = math.MaxUint16
)

// SearchMTU finds the largest packet that reaches the destination. It reports one
// result for each size: the first answer, or that there was none. If an answer comes
// after that, it is another result.
func SearchMTU(ctx context.Context, o Options, emit func(Result) error) (PathMTU, error) {
	o.Hops, o.Size, o.DF, o.search = 0, 0, true, true
	if err := o.Validate(); err != nil {
		return PathMTU{}, err
	}
	t, err := open(o)
	if err != nil {
		return PathMTU{}, err
	}
	name, mtu, err := outgoing(o)
	if err != nil {
		t.close()
		return PathMTU{}, err
	}
	p, err := searchMTU(ctx, o, t, mtu, searchTime, emit)
	p.Interface, p.InterfaceMTU = name, mtu
	return p, err
}

// outgoing returns the interface that leads to the destination. Its MTU is that of
// the link: what the kernel has learned about the path does not count.
func outgoing(o Options) (name string, mtu int, err error) {
	how := netlink.RouteGetOptions{VrfName: o.Device}
	if o.Source.IsValid() {
		how.SrcAddr = o.Source.AsSlice()
	}
	routes, err := netlink.RouteGetWithOptions(o.Target.AsSlice(), &how)
	if err != nil {
		return "", 0, fmt.Errorf("no way to %s: %w", o.Target, err)
	}
	if len(routes) == 0 {
		return "", 0, fmt.Errorf("no way to %s", o.Target)
	}
	link, err := netlink.LinkByIndex(routes[0].LinkIndex)
	if err != nil {
		return "", 0, err
	}
	return link.Attrs().Name, link.Attrs().MTU, nil
}

// searcher is the state of a search.
type searcher struct {
	o      Options
	t      transport
	emit   func(Result) error
	over   <-chan time.Time
	header int

	seq     uint16
	sent    map[uint16]sentSize
	tries   map[int]int  // probes by size
	told    map[int]bool // sizes with a result
	latest  time.Time    // when a probe was sent
	slowest time.Duration
	gap     time.Duration // longer than usual, if answers are missing

	provenFrom uint16 // probes from this one on show that the destination answers
	proven     int    // how many of them were answered

	largest int          // that was answered
	failed  map[int]bool // whether it is certain, by size
	limits  []Limit
}

type sentSize struct {
	size, try int
	at        time.Time
}

// Reasons to end with what is known.
var (
	errTime   = errors.New("the time is over")
	errSilent = errors.New("the destination has stopped answering")
)

func searchMTU(ctx context.Context, o Options, t transport, mtu int, limit time.Duration, emit func(Result) error) (PathMTU, error) {
	defer t.close()
	over := time.NewTimer(limit)
	defer over.Stop()
	s := &searcher{
		o: o, t: t, emit: emit, over: over.C, header: 28,
		sent: map[uint16]sentSize{}, tries: map[int]int{}, told: map[int]bool{}, failed: map[int]bool{}, limits: []Limit{},
	}
	if o.Target.Is6() {
		s.header = 48
	}
	err := s.run(ctx, min(mtu, largestSize))
	p := PathMTU{Reached: s.largest > 0, MTU: s.largest, Limits: s.limits, Complete: err == nil}
	if s.largest > 0 {
		p.TooLarge = s.smallestFailed()
	}
	if errors.Is(err, errTime) || errors.Is(err, errSilent) {
		err = nil
	}
	return p, err
}

func (s *searcher) run(ctx context.Context, top int) error {
	// Usually the first one is answered and that is all. The others tell a limit
	// from a destination that does not answer, and are frequent limits.
	first := []int{top}
	for _, size := range []int{1500, 1280, smallestSize} {
		if size < top {
			first = append(first, size)
		}
	}
	if err := s.try(ctx, first, searchGap); err != nil || s.largest == 0 {
		return err
	}
	for {
		limit := s.smallestFailed()
		switch {
		case limit == 0:
			return nil // the largest one got through
		case limit > s.largest+1:
			if err := s.try(ctx, []int{s.between(limit)}, searchGap); err != nil {
				return err
			}
		case s.failed[limit] || s.reported(s.largest):
			return nil
		default: // loss may have looked like a limit
			delete(s.failed, limit)
			if err := s.try(ctx, []int{limit}, confirmGap); err != nil {
				s.failed[limit] = false // as before
				return err
			}
			if _, still := s.failed[limit]; still {
				s.failed[limit] = true
			} else {
				s.slowDown()
			}
		}
	}
}

// smallestFailed returns the smallest size that got no answer, above all that did.
func (s *searcher) smallestFailed() int {
	smallest := 0
	for size := range s.failed {
		if size > s.largest && (smallest == 0 || size < smallest) {
			smallest = size
		}
	}
	return smallest
}

func (s *searcher) reported(mtu int) bool {
	return slices.ContainsFunc(s.limits, func(l Limit) bool { return l.MTU == mtu })
}

// between chooses the next size: what a router has reported, then one byte more to
// check that, and otherwise the middle.
func (s *searcher) between(limit int) int {
	best := 0
	for _, l := range s.limits {
		if l.MTU > s.largest && l.MTU < limit {
			best = max(best, l.MTU)
		}
	}
	switch {
	case best > 0:
		return best
	case s.reported(s.largest):
		return s.largest + 1
	}
	return (s.largest + limit) / 2
}

// open tells whether a size still needs an answer.
func (s *searcher) open(size int) bool {
	_, failed := s.failed[size]
	return size > s.largest && !failed
}

// try sends packets of some sizes until each got an answer or has failed. Silence
// only counts if the destination then answers as many packets that are known to
// fit, sent in the same rhythm. If it limits its answers, one or more are missing.
// One can also be lost, but not twice in a row because of a limit: after a pause
// that long, a probe of the next round is answered.
func (s *searcher) try(ctx context.Context, sizes []int, gap time.Duration) error {
	isOpen := func() bool { return slices.ContainsFunc(sizes, s.open) }
	for n, before := 0, 0; ; n++ {
		if err := s.round(ctx, sizes, max(gap, s.gap), isOpen); err != nil {
			return err
		}
		if !isOpen() || s.largest == 0 {
			break
		}
		answered, err := s.known(ctx, max(gap, s.gap), isOpen)
		if err != nil {
			return err
		}
		if answered == searchTries || answered == searchTries-1 && before == answered || !isOpen() {
			break
		}
		if n == searchRounds {
			return errSilent
		}
		if before = answered; answered < searchTries-1 {
			s.slowDown()
		}
		// The rhythm goes on, or both could keep step with the limit.
		if err := s.wait(ctx, time.Until(s.latest.Add(max(gap, s.gap))), isOpen); err != nil {
			return err
		}
	}
	for _, size := range sizes {
		if !s.open(size) {
			continue
		}
		s.failed[size] = false
		if err := s.tell(size, Result{Kind: Timeout, Round: s.tries[size]}); err != nil {
			return err
		}
	}
	return nil
}

// known sends packets of a size that got through, and returns how many of them were
// answered.
func (s *searcher) known(ctx context.Context, gap time.Duration, isOpen func() bool) (int, error) {
	size := s.largest
	s.provenFrom, s.proven = s.seq+1, 0
	missing := func() bool { return isOpen() && s.proven < searchTries }
	for n := 1; n <= searchTries && isOpen(); n++ {
		if err := s.send(size); err != nil {
			return 0, err
		}
		if n == searchTries {
			break
		}
		if err := s.wait(ctx, gap, isOpen); err != nil {
			return 0, err
		}
	}
	err := s.wait(ctx, s.patience(), missing)
	return s.proven, err
}

// round sends each size some times. If the destination is known to answer, it ends
// when the next probe is due.
func (s *searcher) round(ctx context.Context, sizes []int, gap time.Duration, isOpen func() bool) error {
	for n := 1; n <= searchTries && isOpen(); n++ {
		for _, size := range sizes {
			// Also after an answer: who answers must not decide how fast we send.
			if err := s.wait(ctx, time.Until(s.latest.Add(probeGap)), isOpen); err != nil {
				return err
			}
			if !s.open(size) {
				continue
			}
			if err := s.send(size); err != nil {
				return err
			}
		}
		if err := s.wait(ctx, gap, isOpen); err != nil {
			return err
		}
	}
	return s.wait(ctx, s.patience()-gap, func() bool { return isOpen() && s.largest == 0 })
}

func (s *searcher) slowDown() { s.gap = min(2*max(s.gap, searchGap), longestGap) }

// patience is how long to wait for the last answer.
func (s *searcher) patience() time.Duration {
	if s.slowest == 0 {
		return s.o.Timeout
	}
	return min(s.o.Timeout, 3*s.slowest+200*time.Millisecond)
}

func (s *searcher) send(size int) error {
	s.seq++
	s.latest = time.Now()
	s.tries[size]++
	s.sent[s.seq] = sentSize{size, s.tries[size], time.Now()}
	err := s.t.send(s.seq, 0, size-s.header)
	if err == nil {
		return nil
	}
	delete(s.sent, s.seq)
	if errors.Is(err, unix.EMSGSIZE) {
		s.failed[size] = true // the route has changed to another interface
	}
	return s.tell(size, Result{Kind: Failed, Detail: err.Error(), Round: s.tries[size]})
}

// wait takes answers until a time has passed since it began, or nothing is open.
func (s *searcher) wait(ctx context.Context, d time.Duration, isOpen func() bool) error {
	end := time.Now().Add(d)
	for isOpen() {
		t := time.NewTimer(time.Until(end))
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-s.over:
			t.Stop()
			return errTime
		case <-t.C:
			return nil
		case a, ok := <-s.t.answers():
			t.Stop()
			if !ok {
				return errors.New("the socket was closed")
			}
			if err := s.take(a); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *searcher) take(a answer) error {
	p, known := s.sent[a.seq]
	if !known {
		return nil // a duplicate
	}
	delete(s.sent, a.seq)
	r := a.Result
	r.Bytes = 0 // the size of the probe says more, and large answers are cut
	r.Round, r.RTT = p.try, float64(a.at.Sub(p.at).Microseconds())/1000
	switch {
	case r.Kind == Reply:
		if a.seq >= s.provenFrom {
			s.proven++
		}
		s.slowest = max(s.slowest, a.at.Sub(p.at))
		if p.size > s.largest {
			s.largest = p.size
			delete(s.told, p.size) // also if it was late
		}
	case r.tooBig():
		if l := (Limit{r.From, r.MTU}); len(s.limits) < maxLimits && !slices.Contains(s.limits, l) {
			s.limits = append(s.limits, l)
		}
		if p.size > s.largest {
			s.failed[p.size] = true
		}
	}
	return s.tell(p.size, r)
}

// tell reports the first result of a size.
func (s *searcher) tell(size int, r Result) error {
	if s.told[size] {
		return nil
	}
	s.told[size] = true
	r.Size = size
	return s.emit(r)
}
