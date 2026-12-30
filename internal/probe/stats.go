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
	From                   []netip.Addr // all that answered, the latest last
	Detail                 string
	MPLS                   []int

	m2      float64   // for StdDev
	History []float64 // recent times, negative if lost
}

const historySize = 60

// Add takes a result into account.
func (s *Stats) Add(r Result) {
	s.Sent++
	if r.Kind == Timeout || r.Kind == Failed {
		s.remember(-1)
		if r.Detail != "" {
			s.Detail = r.Detail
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
	s.From = append(slices.DeleteFunc(s.From, func(a netip.Addr) bool { return a == r.From }), r.From)
	s.Detail, s.MPLS = r.Detail, r.MPLS
	s.remember(r.RTT)
}

func (s *Stats) remember(rtt float64) {
	s.History = append(s.History, rtt)
	if len(s.History) > historySize {
		s.History = s.History[1:]
	}
}

// Loss is the share of probes without answer in percent.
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
	hops []*Stats
	end  int // distance of the destination, 0 while unknown
}

// Add takes a result into account.
func (p *Path) Add(r Result) {
	if r.Hop < 1 || p.end > 0 && r.Hop > p.end {
		return
	}
	if r.Kind == Reply || r.Kind == Unreachable {
		p.end = r.Hop
	}
	for len(p.hops) < r.Hop {
		p.hops = append(p.hops, &Stats{Hop: len(p.hops) + 1})
	}
	p.hops[r.Hop-1].Add(r)
}

// Reached tells whether the end of the path is known.
func (p *Path) Reached() bool { return p.end > 0 }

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
