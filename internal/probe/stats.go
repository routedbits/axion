package probe

import (
	"math"
	"net/netip"
	"slices"
)

// Stats summarizes the results for one hop, or for the destination.
type Stats struct {
	Hop                    int
	Sent, Received         int
	Last, Best, Worst, Avg float64      // milliseconds
	Jitter                 float64      // average difference between consecutive times
	From                   []netip.Addr // who refused, then all that answered, the latest of each last
	Detail                 string
	MPLS                   []int

	refused int       // how many of From have never answered
	m2      float64   // for StdDev
	History []float64 // recent times, negative if lost
}

const historySize = 60

// Add takes a result into account.
func (s *Stats) Add(r Result) {
	s.Sent++
	known := slices.Index(s.From, r.From)
	if r.Kind != Reply && (r.Kind != Exceeded || r.Hop == 0) {
		// Unreachable as well: the probe is lost, and the time is not that of the destination.
		// Exceeded is the answer of a hop, but for the destination it means a loop.
		s.remember(-1)
		if r.Detail != "" {
			s.Detail = r.Detail
		}
		if known >= 0 && known < s.refused {
			s.From = slices.Delete(s.From, known, known+1)
			s.From = slices.Insert(s.From, s.refused-1, r.From)
		} else if known < 0 && r.From.IsValid() {
			s.From = slices.Insert(s.From, s.refused, r.From)
			s.refused++
		}
		if len(r.MPLS) > 0 {
			s.MPLS = r.MPLS
		}
		return
	}
	if s.Received++; s.Received == 1 {
		s.Best, s.Worst, s.Last = r.RTT, r.RTT, r.RTT
	} else {
		s.Jitter += (math.Abs(r.RTT-s.Last) - s.Jitter) / float64(s.Received-1)
	}
	s.Last, s.Best, s.Worst = r.RTT, min(s.Best, r.RTT), max(s.Worst, r.RTT)
	d := r.RTT - s.Avg
	s.Avg += d / float64(s.Received)
	s.m2 += d * (r.RTT - s.Avg)
	if known >= 0 {
		s.From = slices.Delete(s.From, known, known+1)
		if known < s.refused {
			s.refused--
		}
	}
	s.From = append(s.From, r.From)
	s.Detail, s.MPLS = r.Detail, r.MPLS
	s.remember(r.RTT)
}

func (s *Stats) remember(rtt float64) {
	s.History = append(s.History, rtt)
	if len(s.History) > historySize {
		s.History = s.History[1:]
	}
}

// Loss is the share of probes that did not get through in percent.
func (s *Stats) Loss() float64 {
	if s.Sent == 0 {
		return 0
	}
	return 100 * float64(s.Sent-s.Received) / float64(s.Sent)
}

// StdDev is the standard deviation of the times.
func (s *Stats) StdDev() float64 {
	if s.Received < 2 {
		return 0
	}
	return math.Sqrt(s.m2 / float64(s.Received))
}

// Path collects the results for all hops.
type Path struct {
	Target  netip.Addr // may refuse probes, which reached it nevertheless
	hops    []*Stats
	end     int  // where the path ends, 0 while unknown
	replied bool // the destination is there, not a router that refuses
	reached bool
}

// isFrom tells whether a probe has reached the destination, which may also refuse it.
func (r Result) isFrom(target netip.Addr) bool {
	return r.Kind == Reply || r.Kind == Unreachable && r.From.IsValid() && r.From == target
}

// Add takes a result into account.
func (p *Path) Add(r Result) {
	if r.Hop < 1 || p.replied && r.Hop > p.end {
		return
	}
	switch {
	case r.isFrom(p.Target):
		p.end, p.replied, p.reached = r.Hop, true, true
		p.hops = p.hops[:min(len(p.hops), r.Hop)]
	case r.Kind == Unreachable && !p.replied && (p.end == 0 || r.Hop < p.end):
		p.end = r.Hop
	case r.Kind == Exceeded && r.Hop == p.end: // the path has changed and goes on
		p.end, p.replied = 0, false
	}
	for len(p.hops) < r.Hop {
		p.hops = append(p.hops, &Stats{Hop: len(p.hops) + 1})
	}
	p.hops[r.Hop-1].Add(r)
}

// Reached tells whether the destination has answered. A path can also end at a router that
// does not know the way.
func (p *Path) Reached() bool { return p.reached }

// Hops returns the hops up to the end, or up to the last one that answered.
func (p *Path) Hops() []*Stats {
	n := len(p.hops)
	if p.end > 0 {
		return p.hops[:min(n, p.end)]
	}
	for n > 0 && p.hops[n-1].Received == 0 {
		n--
	}
	return p.hops[:n]
}
