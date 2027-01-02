package probe

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// tunnel is a path with a limit.
type tunnel struct {
	mtu    int
	says   []int // what routers report, none if it is empty
	mute   bool  // the destination does not answer
	rate   time.Duration
	lose   func(n int) bool // whether the nth probe or its answer gets lost
	device int              // MTU of another interface that is suddenly used
	out    chan answer
	sizes  []int
	latest time.Time
	burst  int // answers without a pause, 1 if it is missing
	left   float64
	lies   bool // a router always reports one byte less
}

type tunnelSocket struct{ *tunnel }

func (s tunnelSocket) answers() <-chan answer { return s.out }
func (tunnelSocket) close()                   {}
func (s tunnelSocket) send(seq uint16, _, payload int) error {
	size := payload + 28
	s.sizes = append(s.sizes, size)
	a := answer{seq: seq, Result: Result{Kind: Reply, From: addr(9)}}
	switch {
	case s.device > 0 && size > s.device:
		return unix.EMSGSIZE
	case s.lose != nil && s.lose(len(s.sizes)):
		return nil
	case s.lies && size > 1280:
		a.Result = Result{Kind: Unreachable, Detail: packetTooBig, From: addr(1), MTU: size - 1}
	case size > s.mtu:
		if len(s.says) == 0 {
			return nil
		}
		for i, m := range s.says { // each router on its own, the last one again and again
			if i == len(s.says)-1 || size > m {
				a.Result = Result{Kind: Unreachable, Detail: packetTooBig, From: addr(i + 1), MTU: m}
				break
			}
		}
	case s.mute:
		return nil
	case s.rate > 0:
		most := float64(max(s.burst, 1))
		tokens := most
		if !s.latest.IsZero() {
			tokens = min(most, s.left+float64(time.Since(s.latest))/float64(s.rate))
		}
		s.latest, s.left = time.Now(), tokens
		if tokens < 1 {
			return nil
		}
		s.left--
	}
	time.AfterFunc(20*time.Millisecond, func() { a.at = time.Now(); s.out <- a })
	return nil
}

func TestSearchMTU(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 1)) // the same each time
	tests := map[string]struct {
		path  tunnel
		want  PathMTU
		sizes int           // at most so many probes
		time  time.Duration // at most
	}{
		"no limit":      {tunnel{mtu: 1500}, PathMTU{Reached: true, MTU: 1500, Complete: true}, 3, 50 * time.Millisecond},
		"reported":      {tunnel{mtu: 1400, says: []int{1400}}, PathMTU{Reached: true, MTU: 1400, TooLarge: 1401, Limits: []Limit{{addr(1), 1400}}, Complete: true}, 5, 100 * time.Millisecond},
		"two limits":    {tunnel{mtu: 1380, says: []int{1450, 1380}}, PathMTU{Reached: true, MTU: 1380, TooLarge: 1381, Limits: []Limit{{addr(1), 1450}, {addr(2), 1380}}, Complete: true}, 6, 200 * time.Millisecond},
		"says too much": {tunnel{mtu: 1400, says: []int{1490}}, PathMTU{Reached: true, MTU: 1400, TooLarge: 1401, Limits: []Limit{{addr(1), 1490}}, Complete: true}, 12, time.Second},
		"too little":    {tunnel{mtu: 1400, says: []int{1300}}, PathMTU{Reached: true, MTU: 1400, TooLarge: 1401, Limits: []Limit{{addr(1), 1300}}, Complete: true}, 14, time.Second},
		"says nothing":  {tunnel{mtu: 1400, says: []int{0}}, PathMTU{Reached: true, MTU: 1400, TooLarge: 1401, Limits: []Limit{{addr(1), 0}}, Complete: true}, 12, time.Second},
		"black hole":    {tunnel{mtu: 1400}, PathMTU{Reached: true, MTU: 1400, TooLarge: 1401, Complete: true}, 45, 5 * time.Second},
		"tiny":          {tunnel{mtu: 700}, PathMTU{Reached: true, MTU: 700, TooLarge: 701, Complete: true}, 70, 7 * time.Second},
		"loss":          {tunnel{mtu: 1400, lose: func(int) bool { return random.IntN(100) < 10 }}, PathMTU{Reached: true, MTU: 1400, TooLarge: 1401, Complete: true}, 80, 20 * time.Second},
		"lost at once":  {tunnel{mtu: 1500, lose: func(n int) bool { return n == 1 }}, PathMTU{Reached: true, MTU: 1500, Complete: true}, 6, 300 * time.Millisecond},
		"rate limit":    {tunnel{mtu: 1500, rate: time.Second, lose: func(n int) bool { return n == 1 }}, PathMTU{Reached: true, MTU: 1500, Complete: true}, 60, 25 * time.Second},
		"no answer":     {tunnel{mtu: 1500, mute: true}, PathMTU{Complete: true}, 9, 3 * time.Second},
		"only reports":  {tunnel{mtu: 1400, says: []int{1400}, mute: true}, PathMTU{Limits: []Limit{{addr(1), 1400}}, Complete: true}, 7, 3 * time.Second},
		"other device":  {tunnel{mtu: 1500, device: 1420}, PathMTU{Reached: true, MTU: 1420, TooLarge: 1421, Complete: true}, 14, time.Second},
		"goes silent":   {tunnel{mtu: 1400, lose: func(n int) bool { return n > 3 }}, PathMTU{Reached: true, MTU: 1280}, 40, 25 * time.Second},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tt.path.out = make(chan answer, 100)
				o := Options{Target: addr(9)}
				if err := o.Validate(); err != nil {
					t.Fatal(err)
				}
				began, told := time.Now(), map[int]string{}
				got, err := searchMTU(context.Background(), o, tunnelSocket{&tt.path}, 1500, searchTime, func(r Result) error { told[r.Size] = r.Kind; return nil })
				if err != nil {
					t.Fatal(err)
				}
				if got.Reached != tt.want.Reached || got.MTU != tt.want.MTU || got.TooLarge != tt.want.TooLarge || got.Complete != tt.want.Complete || !slices.Equal(got.Limits, tt.want.Limits) {
					t.Errorf("got %+v, want %+v, sent %v", got, tt.want, tt.path.sizes)
				}
				if d := time.Since(began); len(tt.path.sizes) > tt.sizes || d > tt.time {
					t.Errorf("%d probes in %v: %v", len(tt.path.sizes), d, tt.path.sizes)
				}
				if got.Reached && told[got.MTU] != Reply || got.TooLarge > 0 && (told[got.TooLarge] == "" || told[got.TooLarge] == Reply) {
					t.Errorf("reported %v", told)
				}
				time.Sleep(time.Second) // for answers on their way
			})
		})
	}
}

// TestSearchEnds: when the time is over, with what is known, and when nobody
// waits for the result.
func TestSearchEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		o := Options{Target: addr(9)}
		if err := o.Validate(); err != nil {
			t.Fatal(err)
		}
		ignore := func(Result) error { return nil }
		path := tunnelSocket{&tunnel{mtu: 1400, out: make(chan answer, 100)}}
		got, err := searchMTU(context.Background(), o, path, 1500, time.Second, ignore)
		if err != nil || got.Complete || got.MTU < 1280 || got.TooLarge <= got.MTU+1 {
			t.Errorf("%+v, %v", got, err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		began := time.Now()
		time.AfterFunc(100*time.Millisecond, cancel)
		if _, err := searchMTU(ctx, o, path, 1500, searchTime, ignore); !errors.Is(err, context.Canceled) || time.Since(began) > 100*time.Millisecond {
			t.Errorf("%v after %v", err, time.Since(began))
		}
		gone := errors.New("client is gone")
		if _, err := searchMTU(context.Background(), o, path, 1500, searchTime, func(Result) error { return gone }); !errors.Is(err, gone) {
			t.Error(err)
		}
		time.Sleep(time.Second)
	})
}

// TestSearchOnWire: with real packets, and a kernel that has its own opinion.
func TestSearchOnWire(t *testing.T) {
	w := newWire(t, 3)
	// known is what the kernel believes, 0 for the MTU of the interface.
	known := func(target netip.Addr) int {
		routes, err := netlink.RouteGet(target.AsSlice())
		if err != nil || len(routes) != 1 {
			t.Fatal(routes, err)
		}
		return routes[0].MTU
	}
	for target, source := range map[netip.Addr]string{wire4: "10.77.0.1", wire6: "2001:db8:77::1"} {
		search := func(what string, device string, mtu, tooLarge int, limits ...Limit) {
			t.Helper()
			w.clear()
			o := Options{Target: target, Device: device}
			if device != "" {
				o.Source = netip.MustParseAddr(source)
			}
			got, err := SearchMTU(context.Background(), o, func(Result) error { return nil })
			if err != nil || !got.Reached || !got.Complete || got.MTU != mtu || got.TooLarge != tooLarge || got.Interface != "probe0" || got.InterfaceMTU != 1500 || !slices.Equal(got.Limits, limits) {
				t.Errorf("%s: %s: %+v, %v", target, what, got, err)
			}
			w.alike(t, what)
			for _, r := range w.requests {
				if target.Is4() && !r.df {
					t.Errorf("%s: may be fragmented: %+v", what, r)
				}
			}
		}
		w.limit(1500, 0)
		search("no limit", "", 1500, 0)
		w.limit(1400, 1400)
		search("reported", "probe0", 1400, 1401, Limit{router(target), 1400})
		if m := known(target); target.Is4() && m != 0 {
			t.Errorf("%s: the kernel has learned the MTU %d", target, m)
		}
		// Now the kernel believes something wrong.
		w.limit(1400, 1300)
		if err := Run(context.Background(), Options{Target: target, Count: 1, Size: 1450, DF: true}, func(Result) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if m := known(target); m != 1300 {
			t.Errorf("%s: the kernel has learned the MTU %d", target, m)
		}
		w.limit(1492, 0) // quick to find
		search("black hole", "", 1492, 1493)
	}
	if _, err := SearchMTU(context.Background(), Options{Target: netip.MustParseAddr("2001:db8:99::1")}, nil); err == nil {
		t.Error("no route needed")
	}
	got, err := SearchMTU(context.Background(), Options{Target: netip.IPv6Loopback()}, func(Result) error { return nil })
	if err != nil || got.MTU != largestSize || got.TooLarge != 0 {
		t.Errorf("this machine: %+v, %v", got, err)
	}
}

// TestSearchWithFewAnswers: a pause of the destination is no limit of the path. What
// is called complete has to be right, whenever the pauses are.
func TestSearchWithFewAnswers(t *testing.T) {
	for _, path := range []tunnel{
		{rate: time.Second}, {rate: time.Second, burst: 5}, {rate: 200 * time.Millisecond}, {rate: 300 * time.Millisecond, burst: 3},
		{rate: 700 * time.Millisecond, burst: 2}, {rate: 2147 * time.Millisecond, burst: 18}, {rate: 3 * time.Second, burst: 6}, {rate: 10 * time.Second, burst: 4},
	} {
		for _, mtu := range []int{1300, 1400, 1492, 1500} {
			synctest.Test(t, func(t *testing.T) {
				path.mtu, path.out = mtu, make(chan answer, 100)
				p := path
				got := search(t, &p, 1500)
				right := got.MTU == mtu && (got.TooLarge == mtu+1 || mtu == 1500 && got.TooLarge == 0)
				if got.Complete && !right || got.MTU > mtu || got.TooLarge > 0 && got.TooLarge <= mtu {
					t.Errorf("one answer in %v, burst %d, MTU %d: %+v, sent %v", p.rate, p.burst, mtu, got, p.sizes)
				}
			})
		}
	}
}

// TestSearchWithLies: reports are wrong one after the other.
func TestSearchWithLies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := tunnel{lies: true, mtu: 1280, out: make(chan answer, 100)}
		began := time.Now()
		got := search(t, &p, 9000)
		if !got.Complete || got.MTU != 1280 || got.TooLarge != 1281 || len(got.Limits) > maxLimits || len(p.sizes) > 40 {
			t.Errorf("%d probes: %+v", len(p.sizes), got)
		}
		if least := time.Duration(len(p.sizes)-1) * probeGap; time.Since(began) < least {
			t.Errorf("%d probes in %v", len(p.sizes), time.Since(began))
		}
	})
}

func search(t *testing.T, p *tunnel, mtu int) PathMTU {
	t.Helper()
	o := Options{Target: addr(9)}
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	got, err := searchMTU(context.Background(), o, tunnelSocket{p}, mtu, searchTime, func(Result) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // for answers on their way
	return got
}
