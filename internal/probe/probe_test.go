package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/routedbits/axion/internal/testutil"
)

func addr(n int) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, 0, byte(n)}) }

// network is a line of routers that ends at a destination.
type network struct {
	refuses, until int // a router does not know the way, for the first probes
	length         int
	silent         int // hop that never answers
	delay          time.Duration
	at             []time.Time // when it was sent, like sent
	err            error
	out            chan answer
	sent           []int
	closed         bool
}

func (n *network) send(seq uint16, ttl, _ int) error {
	if n.err != nil {
		return n.err
	}
	n.sent, n.at = append(n.sent, ttl), append(n.at, time.Now())
	if ttl == n.silent && ttl != 0 {
		return nil
	}
	a := answer{seq: seq, at: time.Now(), Result: Result{Kind: Exceeded, From: addr(ttl)}}
	if ttl == 0 || ttl >= n.length {
		a.Kind, a.From = Reply, addr(n.length)
	}
	if n.refuses > 0 && ttl >= n.refuses && len(n.sent) <= n.until {
		a.Kind, a.From = Unreachable, addr(n.refuses)
	}
	if n.delay > 0 {
		a.at = a.at.Add(n.delay)
		time.AfterFunc(n.delay, func() { n.out <- a })
		return nil
	}
	n.out <- a
	if ttl == 1 {
		n.out <- a // a duplicate
	}
	return nil
}
func (n *network) answers() <-chan answer { return n.out }
func (n *network) close()                 { n.closed = true }

func collect(t *testing.T, o Options, n *network) (out []Result) {
	t.Helper()
	o.Target = addr(n.length)
	n.out = make(chan answer, 100)
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), o, n, func(r Result) error { out = append(out, r); return nil }); err != nil {
		t.Fatal(err)
	}
	if !n.closed {
		t.Error("socket left open")
	}
	return out
}

func TestPing(t *testing.T) {
	start := time.Now()
	got := collect(t, Options{Count: 3, Interval: 100 * time.Millisecond}, &network{length: 4})
	if d := time.Since(start); d < 200*time.Millisecond || d > time.Second {
		t.Errorf("took %v", d)
	}
	var s Stats
	for i, r := range got {
		if r.Kind != Reply || r.Round != i+1 || r.Hop != 0 || r.From != addr(4) || r.RTT < 0 {
			t.Errorf("%+v", r)
		}
		s.Add(r)
	}
	if s.Sent != 3 || s.Loss() != 0 {
		t.Errorf("%+v", s)
	}
}

func TestTrace(t *testing.T) {
	n := &network{length: 4, silent: 2}
	var p Path
	for _, r := range collect(t, Options{Count: 3, Hops: 30, Interval: 100 * time.Millisecond, Timeout: 150 * time.Millisecond}, n) {
		p.Add(r)
	}
	hops := p.Hops()
	if len(hops) != 4 || !p.Reached() {
		t.Fatalf("%d hops", len(hops))
	}
	for i, h := range hops {
		want := 3
		if i+1 == n.silent {
			want = 0
		}
		if h.Hop != i+1 || h.Sent != 3 || h.Received != want || want > 0 && !slices.Equal(h.From, []netip.Addr{addr(i + 1)}) {
			t.Errorf("%+v", h)
		}
	}
	if len(n.sent) > 3*6 {
		t.Errorf("kept probing behind the destination: %v", n.sent)
	}
}

func TestRunEnds(t *testing.T) {
	o := Options{Target: addr(1)}
	if err := o.Validate(); err != nil {
		t.Fatal(err)
	}
	gone := errors.New("client is gone")
	n := &network{length: 1, out: make(chan answer, 9)}
	if err := run(context.Background(), o, n, func(Result) error { return gone }); !errors.Is(err, gone) {
		t.Errorf("err = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := run(ctx, o, n, func(Result) error { cancel(); return nil }); err != nil {
		t.Errorf("err = %v", err)
	}
	o.Count = 1
	n.err = errors.New("network is unreachable")
	if err := run(context.Background(), o, n, func(r Result) error {
		if r.Kind != Failed || r.Detail != "network is unreachable" {
			t.Errorf("%+v", r)
		}
		return nil
	}); err != nil {
		t.Errorf("err = %v", err)
	}
}

func TestValidate(t *testing.T) {
	for _, o := range []Options{
		{}, {Target: netip.MustParseAddr("224.0.0.1")}, {Target: addr(1), Source: netip.IPv6Loopback()}, {Target: addr(1), Hops: 65},
		{Target: addr(1), Count: -1}, {Target: addr(1), Interval: 1}, {Target: addr(1), Timeout: time.Hour}, {Target: addr(1), Size: 65000},
	} {
		if o.Validate() == nil {
			t.Errorf("%+v accepted", o)
		}
	}
}

func marshal(t *testing.T, m icmp.Message) []byte {
	t.Helper()
	b, err := m.Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParse(t *testing.T) {
	const id, seq = 0xabcd, 7
	echo := func(kind icmp.Type, id int) []byte {
		return marshal(t, icmp.Message{Type: kind, Body: &icmp.Echo{ID: id, Seq: seq, Data: make([]byte, 100)}})
	}
	quote4 := append([]byte{0x45, 0, 0, 0, 0, 0, 0, 0, 1, protocolICMP, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2}, echo(ipv4.ICMPTypeEcho, id)...)
	quote6 := append(append([]byte{0x60, 0, 0, 0, 0, 0, protocolV6, 1}, make([]byte, 32)...), echo(ipv6.ICMPTypeEchoRequest, id)...)
	mpls := []icmp.Extension{&icmp.MPLSLabelStack{Class: 1, Type: 1, Labels: []icmp.MPLSLabel{{Label: 16014, S: true, TTL: 1}}}}
	tooBig := marshal(t, icmp.Message{Type: ipv4.ICMPTypeDestinationUnreachable, Code: 4, Body: &icmp.DstUnreach{Data: quote4}})
	binary.BigEndian.PutUint16(tooBig[6:], 1400)

	tests := map[string]struct {
		b    []byte
		is4  bool
		want *Result
	}{
		"reply":           {echo(ipv4.ICMPTypeEchoReply, id), true, &Result{Kind: Reply, Bytes: 108}},
		"reply 6":         {echo(ipv6.ICMPTypeEchoReply, id), false, &Result{Kind: Reply, Bytes: 108}},
		"foreign reply":   {echo(ipv4.ICMPTypeEchoReply, 1), true, nil},
		"request":         {echo(ipv4.ICMPTypeEcho, id), true, nil},
		"exceeded":        {marshal(t, icmp.Message{Type: ipv4.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: quote4}}), true, &Result{Kind: Exceeded}},
		"mpls":            {marshal(t, icmp.Message{Type: ipv4.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: quote4, Extensions: mpls}}), true, &Result{Kind: Exceeded, MPLS: []int{16014}}},
		"exceeded 6":      {marshal(t, icmp.Message{Type: ipv6.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: quote6}}), false, &Result{Kind: Exceeded}},
		"too big":         {tooBig, true, &Result{Kind: Unreachable, Detail: "packet too big", MTU: 1400}},
		"too big 6":       {marshal(t, icmp.Message{Type: ipv6.ICMPTypePacketTooBig, Body: &icmp.PacketTooBig{MTU: 1280, Data: quote6}}), false, &Result{Kind: Unreachable, Detail: "packet too big", MTU: 1280}},
		"filtered":        {marshal(t, icmp.Message{Type: ipv4.ICMPTypeDestinationUnreachable, Code: 13, Body: &icmp.DstUnreach{Data: quote4}}), true, &Result{Kind: Unreachable, Detail: "filtered"}},
		"unknown code 6":  {marshal(t, icmp.Message{Type: ipv6.ICMPTypeDestinationUnreachable, Code: 99, Body: &icmp.DstUnreach{Data: quote6}}), false, &Result{Kind: Unreachable, Detail: "unreachable, code 99"}},
		"other protocol":  {marshal(t, icmp.Message{Type: ipv4.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: slices.Concat(quote4[:9], []byte{17}, quote4[10:])}}), true, nil},
		"short quotation": {marshal(t, icmp.Message{Type: ipv4.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: quote4[:22]}}), true, nil},
		"garbage":         {[]byte{1}, true, nil},
	}
	for name, tt := range tests {
		a, ok := parse(tt.b, tt.is4, id)
		if ok != (tt.want != nil) {
			t.Errorf("%s: recognized: %v", name, ok)
			continue
		}
		if !ok {
			continue
		}
		if a.seq != seq || a.Kind != tt.want.Kind || a.Detail != tt.want.Detail || a.MTU != tt.want.MTU || a.Bytes != tt.want.Bytes || !slices.Equal(a.MPLS, tt.want.MPLS) {
			t.Errorf("%s: %+v, want %+v", name, a, tt.want)
		}
	}
}

func TestStats(t *testing.T) {
	var s Stats
	for _, rtt := range []float64{10, 20, 0, 60} {
		r := Result{Kind: Reply, RTT: rtt, From: addr(int(rtt / 60))}
		if rtt == 0 {
			r.Kind = Timeout
		}
		s.Add(r)
	}
	if s.Sent != 4 || s.Received != 3 || s.Loss() != 25 || s.Best != 10 || s.Worst != 60 || s.Avg != 30 || s.Last != 60 || s.Jitter != 25 ||
		math.Abs(s.StdDev()-21.602) > 0.001 || !slices.Equal(s.From, []netip.Addr{addr(0), addr(1)}) || !slices.Equal(s.History, []float64{10, 20, -1, 60}) {
		t.Errorf("%+v", s)
	}
	if e := (&Stats{}); e.Loss() != 0 || e.StdDev() != 0 {
		t.Error("nothing sent, but something lost")
	}
}

// TestUnreachable: an error message is no answer of the destination, however fast it is.
func TestUnreachable(t *testing.T) {
	router, target := addr(1), addr(2)
	refused := Result{Hop: 2, Kind: Unreachable, From: router, RTT: 1, Detail: "host unreachable"}
	var s Stats
	s.Add(refused)
	if s.Sent != 1 || s.Received != 0 || s.Loss() != 100 || s.Avg != 0 || s.Detail != refused.Detail || !slices.Equal(s.From, []netip.Addr{router}) {
		t.Errorf("%+v", s)
	}
	p := Path{Target: target}
	p.Add(Result{Hop: 1, Kind: Exceeded, From: router, RTT: 1})
	p.Add(refused)
	if h := p.Hops(); len(h) != 2 || h[0].Loss() != 0 || p.Reached() {
		t.Errorf("%d hops, reached: %v", len(h), p.Reached())
	}
	p.Add(Result{Hop: 2, Kind: Reply, From: target, RTT: 4})
	p.Add(refused)
	if h := p.Hops()[1]; h.Loss() < 66 || h.Avg != 4 || !slices.Equal(h.From, []netip.Addr{router, target}) || !p.Reached() {
		t.Errorf("%+v, reached: %v", h, p.Reached())
	}
}

// TestLoop: the packets of a ping go in circles until a router gives up.
func TestLoop(t *testing.T) {
	var s Stats
	s.Add(Result{Kind: Exceeded, From: addr(1), RTT: 1})
	if s.Received != 0 || s.Loss() != 100 || !slices.Equal(s.From, []netip.Addr{addr(1)}) {
		t.Errorf("%+v", s)
	}
}

// TestRefusals: the latest one is the last of its kind, and answers come behind them.
func TestRefusals(t *testing.T) {
	var s Stats
	for _, n := range []int{1, 2, 3, 1} {
		s.Add(Result{Hop: 2, Kind: Unreachable, From: addr(n)})
	}
	if want := []netip.Addr{addr(2), addr(3), addr(1)}; !slices.Equal(s.From, want) {
		t.Errorf("%v, want %v", s.From, want)
	}
	s.Add(Result{Hop: 2, Kind: Exceeded, From: addr(3)})
	s.Add(Result{Hop: 2, Kind: Unreachable, From: addr(4)})
	if want := []netip.Addr{addr(2), addr(1), addr(4), addr(3)}; !slices.Equal(s.From, want) {
		t.Errorf("%v, want %v", s.From, want)
	}
}

// TestPathChanges: the hops and whether the destination was reached fit together.
func TestPathChanges(t *testing.T) {
	target := addr(9)
	reply := func(hop int) Result { return Result{Hop: hop, Kind: Reply, From: target} }
	exceeded := func(hop int) Result { return Result{Hop: hop, Kind: Exceeded, From: addr(hop)} }
	refused := func(hop int) Result { return Result{Hop: hop, Kind: Unreachable, From: addr(1)} }
	for name, x := range map[string]struct {
		results []Result
		hops    int
		reached bool
	}{
		"reply, then refused before it":   {[]Result{exceeded(1), exceeded(2), reply(3), refused(2)}, 3, true},
		"refused, then a reply behind":    {[]Result{exceeded(1), refused(2), reply(3)}, 3, true},
		"refused at all distances":        {[]Result{exceeded(1), refused(3), refused(2), refused(4)}, 2, false},
		"refused, then the way goes on":   {[]Result{exceeded(1), refused(2), refused(3), exceeded(2), exceeded(3)}, 3, false},
		"replies at all distances":        {[]Result{reply(4), exceeded(1), reply(3), exceeded(2), reply(5)}, 3, true},
		"the way to the target is longer": {[]Result{exceeded(1), reply(2), reply(3), exceeded(2), exceeded(3), reply(4)}, 4, true},
	} {
		p := Path{Target: target}
		for _, r := range x.results {
			p.Add(r)
		}
		if h := p.Hops(); len(h) != x.hops || p.Reached() != x.reached {
			t.Errorf("%s: %d hops, reached: %v", name, len(h), p.Reached())
		}
	}
}

// TestPathRecovers: what is behind a router is examined again once it forwards again.
func TestPathRecovers(t *testing.T) {
	n := &network{length: 4, refuses: 2, until: 5}
	var p Path
	for _, r := range collect(t, Options{Count: 4, Hops: 20, Interval: 250 * time.Millisecond, Timeout: 200 * time.Millisecond}, n) {
		p.Add(r)
	}
	if len(p.Hops()) != 4 || !p.Reached() {
		t.Errorf("%d hops, reached: %v, sent %v", len(p.Hops()), p.Reached(), n.sent)
	}
}

func TestUnreachedPath(t *testing.T) {
	var p Path
	p.Add(Result{Hop: 1, Kind: Exceeded})
	for h := 2; h <= 30; h++ {
		p.Add(Result{Hop: h, Kind: Timeout})
	}
	if len(p.Hops()) != 1 || p.Reached() {
		t.Errorf("%d hops", len(p.Hops()))
	}
}

func TestSocket(t *testing.T) {
	testutil.RequireNamespace(t)
	for _, target := range []string{"127.0.0.1", "::1"} {
		for _, hops := range []int{0, 5} {
			n := 0
			o := Options{Target: netip.MustParseAddr(target), Count: 2, Interval: MinInterval, Hops: hops, Size: 56, DF: hops == 0}
			err := Run(context.Background(), o, func(r Result) error {
				if r.Kind != Reply || r.From != o.Target || r.Bytes != 64 || r.TTL != max(64, 0) && hops == 0 {
					t.Errorf("%s: %+v", target, r)
				}
				n++
				return nil
			})
			if err != nil || n < 2 {
				t.Errorf("%s: %d results, %v", target, n, err)
			}
		}
	}
	if err := Run(context.Background(), Options{}, nil); err == nil {
		t.Error("no target needed")
	}
	if err := Run(context.Background(), Options{Target: addr(1), Source: addr(99)}, nil); err == nil {
		t.Error("foreign source accepted")
	}
}

// TestStall: if somebody reads the results slowly, or not for a while, rounds keep their
// interval, and what was answered in time is not lost.
func TestStall(t *testing.T) {
	once := func(r Result) {
		if r.Round == 3 && r.Hop <= 1 {
			time.Sleep(time.Minute)
		}
	}
	always := func(Result) { time.Sleep(150 * time.Millisecond) }
	for name, x := range map[string]struct {
		hops int
		read func(Result)
	}{"ping once": {0, once}, "ping always": {0, always}, "mtr once": {5, once}, "mtr always": {5, always}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := &network{length: 3, delay: 300 * time.Millisecond, out: make(chan answer, 100)}
				o := Options{Target: addr(3), Hops: x.hops, Count: 10, Interval: MinInterval, Timeout: 500 * time.Millisecond}
				if err := o.Validate(); err != nil {
					t.Fatal(err)
				}
				lost := 0
				err := run(t.Context(), o, n, func(r Result) error {
					if r.Kind == Timeout {
						lost++
					}
					x.read(r)
					return nil
				})
				if err != nil || lost > 0 {
					t.Errorf("%d answers are lost, %v", lost, err)
				}
				var last time.Time
				for i, at := range n.at {
					if n.sent[i] > 1 {
						continue
					}
					if d := at.Sub(last); d < o.Interval {
						t.Errorf("two rounds %s apart", d)
					}
					last = at
				}
			})
		})
	}
}

// TestLate: an answer after the timeout is none, also if nobody has looked before.
func TestLate(t *testing.T) {
	n := &network{length: 3, delay: 501 * time.Millisecond}
	synctest.Test(t, func(t *testing.T) {
		for _, r := range collect(t, Options{Count: 3, Interval: MinInterval, Timeout: 500 * time.Millisecond}, n) {
			if r.Kind != Timeout {
				t.Errorf("%+v", r)
			}
		}
	})
}
