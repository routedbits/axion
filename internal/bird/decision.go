package bird

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Reasons why a route is not the active one: what the active one is better at. BIRD does not
// tell, so they are found in the order in which it compares.
const (
	ByPreference      = "preference"
	ByNextHop         = "next-hop" // there is no route to it
	ByStale           = "stale"    // kept by long-lived graceful restart
	ByLocalPreference = "local-preference"
	ByAIGP            = "aigp"
	ByPathLength      = "as-path-length"
	ByOrigin          = "origin"
	ByMED             = "metric"
	ByExternal        = "external" // the active one is from an external neighbor
	ByIGPMetric       = "igp-metric"
	ByRouterID        = "router-id"
	ByClusterList     = "cluster-list-length"
	ByAddress         = "neighbor-address"
)

// fromBGP is the Protocol of routes from BGP.
const fromBGP = "BGP"

// explain sets the reasons. The routes must include all to each of their prefixes.
func (d Daemon) explain(ctx context.Context, routes []*Route) {
	var sessions map[string]*Session // not always needed
	for len(routes) > 0 {
		n := slices.IndexFunc(routes, func(r *Route) bool { return r.Prefix != routes[0].Prefix })
		if n < 0 {
			n = len(routes)
		}
		same := routes[:n]
		routes = routes[n:]
		i := slices.IndexFunc(same, func(r *Route) bool { return r.Active })
		if i < 0 {
			continue
		}
		for _, r := range same {
			if r.Active {
				continue
			}
			why, undecided := compare(same[i], r)
			if undecided {
				if sessions == nil {
					l, err := d.Sessions(ctx)
					if err != nil {
						return
					}
					sessions = map[string]*Session{}
					for _, s := range l {
						sessions[s.protocol] = s
					}
				}
				why = compareNeighbors(same[i], r, sessions[same[i].session], sessions[r.session])
			}
			r.InactiveReason = why
		}
	}
}

// decide returns the first reason that makes a difference. It is empty if there is none, or if
// it speaks for the other route: then BIRD knew something that is not seen here.
func decide(steps []step) (reason string, undecided bool) {
	for _, s := range steps {
		switch {
		case s.order < 0:
			return s.reason, false
		case s.order > 0:
			return "", false
		}
	}
	return "", true
}

// step compares one property: order is negative if the active route is better.
type step struct {
	reason string
	order  int
}

// unknown is an order that gives no reason.
const unknown = 1

func comparePaths(active, other string) int {
	a, b := pathLength(active), pathLength(other)
	switch {
	case strings.HasSuffix(other, Cut) && !strings.HasSuffix(active, Cut) && a < b:
		return -1 // and even more so with the rest
	case strings.HasSuffix(other, Cut), strings.HasSuffix(active, Cut):
		return unknown
	}
	return cmp.Compare(a, b)
}

// compare looks at what the routes themselves tell.
func compare(active, r *Route) (reason string, undecided bool) {
	if reason, same := decide([]step{{ByPreference, cmp.Compare(r.Preference, active.Preference)}}); !same {
		return reason, false
	}
	if active.Protocol != fromBGP || r.Protocol != fromBGP {
		return "", false
	}
	no := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	unreachable := func(r *Route) int { return no(r.Type == "unreachable") }
	steps := []step{
		{ByNextHop, unreachable(active) - unreachable(r)},
		{ByStale, no(active.stale) - no(r.stale)},
		{ByLocalPreference, cmp.Compare(number(r.LocalPref, 100), number(active.LocalPref, 100))},
		{ByAIGP, cmp.Compare(active.aigp(), r.aigp())},
		{ByPathLength, comparePaths(active.ASPath, r.ASPath)},
		{ByOrigin, slices.Index(origins, active.Origin) - slices.Index(origins, r.Origin)},
	}
	if from := firstAS(active.ASPath); from == firstAS(r.ASPath) { // else it means nothing
		med := cmp.Compare(number(active.MED, 0), number(r.MED, 0))
		if from == "" && med != 0 {
			med = unknown // BIRD takes the local AS of the session, which is not known here
		}
		steps = append(steps, step{ByMED, med})
	}
	return decide(steps)
}

// compareNeighbors looks at who sent the routes, if they are equal otherwise.
func compareNeighbors(active, r *Route, a, b *Session) string {
	if a == nil || b == nil {
		return ""
	}
	internal := func(s *Session) int {
		if strings.HasPrefix(s.Kind, "internal") {
			return 1
		}
		return 0
	}
	id := func(r *Route, s *Session) netip.Addr {
		x, _ := netip.ParseAddr(cmp.Or(r.OriginatorID, s.PeerID))
		return x
	}
	address := func(s *Session) netip.Addr {
		x, _ := netip.ParseAddr(s.Neighbor)
		return x.WithZone("")
	}
	if a.Kind == "" || b.Kind == "" || !id(active, a).IsValid() || !id(r, b).IsValid() {
		return "" // the session is down
	}
	reason, _ := decide([]step{
		{ByExternal, internal(a) - internal(b)},
		{ByIGPMetric, cmp.Compare(number(active.IGPMetric, 0), number(r.IGPMetric, 0))},
		{ByRouterID, id(active, a).Compare(id(r, b))},
		{ByClusterList, len(strings.Fields(active.ClusterList)) - len(strings.Fields(r.ClusterList))},
		{ByAddress, address(a).Compare(address(b))},
	})
	return reason
}

// origins are the values of the attribute, the best one first.
var origins = []string{"IGP", "EGP", "Incomplete"}

// number reads a value that is worth def if it is missing. What is no number is the worst one.
func number(s string, def uint64) uint64 {
	if s == "" {
		return def
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return math.MaxUint64
	}
	return n
}

// aigp is the accumulated metric with that to the next hop.
func (r *Route) aigp() uint64 {
	if r.AIGP == "" {
		return math.MaxUint64 // no metric is worse than any
	}
	return number(r.metric, math.MaxUint64)
}

// pathLength counts a set as one AS, and a confederation as none.
func pathLength(path string) (n int) {
	set, confederation := false, false
	for _, f := range strings.Fields(path) {
		confederation = confederation || strings.HasPrefix(f, "(")
		if !confederation && !set {
			n++
		}
		set = (set || strings.HasPrefix(f, "{")) && !strings.Contains(f, "}")
		confederation = confederation && !strings.HasSuffix(f, ")")
	}
	return n
}

// firstAS is the neighbor AS, outside of this confederation. It is empty for routes of our own.
func firstAS(path string) string {
	inside := false
	for _, f := range strings.Fields(path) {
		inside = inside || strings.HasPrefix(f, "(")
		if !inside {
			if strings.HasPrefix(f, "{") {
				return ""
			}
			return f
		}
		inside = !strings.HasSuffix(f, ")")
	}
	return ""
}

// validate sets the RPKI state of routes, if there are RPKI servers. It asks BIRD once for each
// prefix and origin, unless the state was a condition already.
func (d Daemon) validate(ctx context.Context, state string, routes []*Route) {
	routes = slices.DeleteFunc(slices.Clone(routes), func(r *Route) bool { return r.Protocol != fromBGP })
	if state != "" || len(routes) == 0 {
		for _, r := range routes {
			r.RPKI = state
		}
		return
	}
	if err := d.session(ctx, func(ask asker) error {
		last, state := "", "" // the paths to a prefix are together, and most have the same origin
		for _, r := range routes {
			p, err := netip.ParsePrefix(r.Prefix)
			if err != nil {
				continue
			}
			question := fmt.Sprintf("eval roa_check(%s, %s, %s)", originTable(p.Addr().Is4()), p, r.origin)
			if question != last {
				last, state = question, ""
				if err := ask(question, func(l line) bool {
					if i := strings.LastIndex(l.text, ")"); i >= 0 {
						state = map[string]string{"0": "unknown", "1": "valid", "2": "invalid"}[l.text[i+1:]]
					}
					return true
				}); err != nil {
					return err
				}
			}
			r.RPKI = state
		}
		return nil
	}); err != nil { // mostly because there are no servers; a part of the states would mislead
		for _, r := range routes {
			r.RPKI = ""
		}
	}
}
