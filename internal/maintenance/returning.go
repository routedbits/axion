package maintenance

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/bird"
)

const (
	// silence is how long a neighbor may take to begin, or to go on, with sending its routes again,
	// and BIRD to answer.
	silence = 5 * time.Second
	// received is the pause after the last routes, for the kernel to get them too.
	received = time.Second
	// longest is how long the router waits for all of them. The API answers only after that.
	longest = time.Minute
)

// arrival is how much of a session has come again.
type arrival struct {
	Target
	family string
	routes uint64 // that the policies accepted before, or 0 if others will decide
	from   counts // until then
	last   uint64 // received
	news   time.Time
	heard  bool
}

// counts are of updates, also of those that change nothing.
type counts struct{ received, accepted uint64 }

func count(f *bird.Family) (n counts) {
	for _, c := range f.Changes {
		if c.Name == "import updates" {
			n = counts{c.Received, c.Received - min(c.Filtered, c.Received)}
		}
	}
	return n
}

// resending returns the sessions that send their routes again once w does not change the
// preference of these any more, while rest goes on.
func (m *Manager) resending(ctx context.Context, w Work, rest []Work) ([]*arrival, error) {
	if w.CloseSessions {
		return nil, nil // they start anew
	}
	l, err := m.Routing.Sessions(ctx)
	if err != nil {
		return nil, err
	}
	var others, own []Target
	for _, o := range rest {
		others = append(others, m.neighbors(o)...)
	}
	if m.Own != nil {
		own = m.Own()
	}
	var out []*arrival
	mine := m.neighbors(w)
	for _, s := range l {
		if !s.Up() || !s.Resends() || !among(mine, s) || among(others, s) || slices.Contains(w.Kept, neighbor(s)) {
			continue
		}
		unknown := among(own, s)
		if w.Target == (Target{}) && s.PeerAS == s.LocalAS && !unknown {
			continue // those from the own AS have kept their preference
		}
		for _, f := range s.Families {
			if f.Imported == 0 && !unknown {
				continue
			}
			n := count(f)
			a := &arrival{Target: neighbor(s), family: f.Name, routes: f.Imported, from: n, last: n.received}
			if unknown {
				a.routes = 0
			}
			out = append(out, a)
		}
	}
	return out, nil
}

// over tells whether all routes are there, or no more of them come.
func (a *arrival) over(sessions []*bird.Session, now time.Time) bool {
	s := find(sessions, a.Target)
	if s == nil {
		return true
	}
	i := slices.IndexFunc(s.Families, func(f *bird.Family) bool { return f.Name == a.family })
	if i < 0 {
		return true
	}
	n := count(s.Families[i])
	if n.received < a.from.received {
		a.from = counts{} // another session
	}
	if n.received != a.last {
		a.last, a.news, a.heard = n.received, now, true
	}
	return a.routes > 0 && n.accepted >= a.from.accepted+a.routes || now.Sub(a.news) >= silence
}

// await waits until the routes are there again, or ctx ends.
func (m *Manager) await(ctx context.Context, all []*arrival) {
	ctx, cancel := context.WithTimeout(ctx, longest)
	defer cancel()
	start := time.Now()
	for _, a := range all {
		a.news = start
	}
	missing, answer := slices.Clone(all), start
	for len(missing) > 0 {
		sessions, err := m.Routing.Sessions(ctx)
		now := time.Now()
		if err == nil {
			answer = now
			missing = slices.DeleteFunc(missing, func(a *arrival) bool { return a.over(sessions, now) })
		} else if now.Sub(answer) >= silence {
			m.Log.Warn("cannot wait for the routes of the neighbors", "error", err)
			return
		}
		pause := 200 * time.Millisecond
		if len(missing) == 0 {
			pause = received
		} else if now.Sub(start) >= silence {
			pause = time.Second
		}
		select {
		case <-ctx.Done():
			if len(missing) > 0 {
				m.Log.Warn("returning to service before all routes are there again", "neighbors", names(missing))
			}
			return
		case <-time.After(pause):
		}
	}
	if silent := slices.DeleteFunc(all, func(a *arrival) bool { return a.heard }); len(silent) > 0 {
		m.Log.Warn("neighbors have not sent their routes again", "neighbors", names(silent))
	}
}

func names(l []*arrival) string {
	var out []string
	for _, a := range l {
		out = append(out, a.String())
	}
	return strings.Join(unique(out), ", ")
}
