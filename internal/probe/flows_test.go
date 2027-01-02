package probe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/testutil"
)

// twoPaths is a network in which odd flows go through one router at hop 2 and even ones
// through another, behind which every fourth packet to the destination is lost. Hop 3
// never answers, and the destination is hop 4.
type twoPaths struct {
	silent bool          // the destination
	stall  time.Duration // of the one who reads the results, in the middle of the measurement
	delay  time.Duration // of the answers of the destination
	out    chan flowAnswer
	sent   map[[2]int]int // by flow and distance
	at     []time.Time
	flows  []time.Time // when the last packet to the destination was sent, by flow
	starts []time.Time // when the search for the hops of a flow began
	closed bool
}

func (p *twoPaths) send(flow int, n uint32, ttl int) error {
	p.sent[[2]int{flow, ttl}]++
	p.at = append(p.at, time.Now())
	if ttl == 0 {
		p.flows = append(p.flows, time.Now())
	}
	if ttl == 1 {
		p.starts = append(p.starts, time.Now())
	}
	a := flowAnswer{flow: flow, n: n, at: time.Now().Add(5 * time.Millisecond), Result: Result{Kind: Exceeded, From: addr(ttl)}}
	switch tries := p.sent[[2]int{flow, ttl}]; {
	case ttl == 2 && flow%2 == 1:
		a.From = addr(20)
		if tries == 1 && flow == 1 {
			return nil // a limit for answers
		}
	case ttl == 3:
		return nil
	case ttl == 0 || ttl >= 4:
		if p.silent || ttl == 0 && flow%2 == 1 && tries%4 == 0 {
			return nil
		}
		a.Kind, a.From, a.Detail = Unreachable, addr(4), "port unreachable"
	}
	if ttl == 0 {
		a.at = a.at.Add(p.delay)
	}
	if p.stall > 0 && ttl == 0 { // while others are already on the way
		a.at = time.Now().Add(300 * time.Millisecond)
		time.AfterFunc(300*time.Millisecond, func() { p.out <- a })
		return nil
	}
	p.out <- a
	return nil
}
func (p *twoPaths) answers() <-chan flowAnswer { return p.out }
func (p *twoPaths) sourcePort(flow int) int    { return 40000 + flow }
func (p *twoPaths) close()                     { p.closed = true }

func testFlows(t *testing.T, p *twoPaths) *Flows {
	t.Helper()
	var l Flows
	synctest.Test(t, func(t *testing.T) {
		p.out, p.sent = make(chan flowAnswer, 100), map[[2]int]int{}
		o := Options{Target: addr(4), Paths: 4, Count: 20}
		if err := o.Validate(); err != nil {
			t.Fatal(err)
		}
		emit := func(r Result) error {
			l.Add(r)
			if r.Hop == 0 && r.Flow == 2 && r.Round == 5 {
				time.Sleep(p.stall)
			}
			return nil
		}
		if err := runFlows(t.Context(), o, p, emit); err != nil {
			t.Fatal(err)
		}
	})
	for i := range p.flows[4:] { // four flows in turn
		if d := p.flows[i+4].Sub(p.flows[i]); d < flowTimeout {
			t.Fatalf("two packets of a flow %s apart", d)
		}
	}
	for i := range p.starts[1:] {
		if d := p.starts[i+1].Sub(p.starts[i]); d < 500*time.Millisecond {
			t.Fatalf("a router is asked again after %s", d)
		}
	}
	for i := range p.at[1:] {
		if d := p.at[i+1].Sub(p.at[i]); d < flowGap {
			t.Fatalf("packets %s apart", d)
		}
	}
	for key, n := range p.sent {
		if key[1] > 4 && !p.silent || key[1] > 2+beyond || key[1] > 3 && n > 1 && p.silent {
			t.Errorf("flow %d: %d packets with distance %d", key[0], n, key[1])
		}
		if key[1] > 0 && n > hopTries || key[1] == 0 && n != 20 {
			t.Errorf("flow %d: %d packets with distance %d", key[0], n, key[1])
		}
	}
	if !p.closed {
		t.Error("sockets left open")
	}
	return &l
}

func TestPaths(t *testing.T) {
	l := testFlows(t, &twoPaths{})
	for i, f := range l.All() {
		lost, second := 0, addr(2)
		if i%2 == 1 {
			lost, second = 5, addr(20)
		}
		if f.Stats.Sent != 20 || f.Stats.Received != 20-lost || f.Number != i+1 || f.SourcePort != 40000+i {
			t.Errorf("%+v", f)
		}
		if want := []netip.Addr{addr(1), second, {}}; !slices.Equal(f.Path(), want) {
			t.Errorf("flow %d: path %v", f.Number, f.Path())
		}
	}
	got := fmt.Sprint(l.Hops())
	// Loss is that of the flows: the router that did not answer at first has none of its own.
	if want := fmt.Sprint([]SharedHop{
		{1, addr(1), []int{1, 2, 3, 4}, 2, 80, 70}, {2, addr(2), []int{1, 3}, 0, 40, 40}, {2, addr(20), []int{2, 4}, 2, 40, 30},
		{3, netip.Addr{}, []int{1, 2, 3, 4}, 2, 80, 70},
	}); got != want || !l.Reached() {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestPathsWithoutAnswer(t *testing.T) {
	l := testFlows(t, &twoPaths{silent: true})
	if h := l.Hops(); l.Reached() || len(h) != 3 || h[2].Hop != 2 {
		t.Errorf("reached %v, hops %+v", l.Reached(), h)
	}
}

// TestPathsStall: if nobody reads the results for a while, the rest is sent later and not at once,
// and what was answered in time is not lost.
func TestPathsStall(t *testing.T) {
	for i, f := range testFlows(t, &twoPaths{stall: time.Minute}).All() {
		if f.Stats.Sent != 20 || f.Stats.Received != 20-i%2*5 {
			t.Errorf("flow %d: %d of %d answered", f.Number, f.Stats.Received, f.Stats.Sent)
		}
	}
}

// TestPathsLate: what comes after the timeout can be the repeated answer after a lost one.
func TestPathsLate(t *testing.T) {
	for _, f := range testFlows(t, &twoPaths{delay: flowTimeout}).All() {
		if f.Stats.Received > 0 {
			t.Errorf("flow %d: %d late answers count", f.Number, f.Stats.Received)
		}
	}
}

// TestRefused: a closed port is an answer, a router that refuses is not.
func TestRefused(t *testing.T) {
	var l Flows
	l.Add(Result{Flow: 1, Kind: Unreachable, From: addr(9), Detail: "filtered"})
	l.Add(Result{Flow: 1, Kind: Reply, From: addr(4), Detail: "port closed"})
	if f := l.All()[0]; f.Refused != "filtered from 10.0.0.9" || f.Stats.Sent != 2 || f.Stats.Received != 1 {
		t.Errorf("%+v", f)
	}
}

func TestPathOptions(t *testing.T) {
	for want, o := range map[string]Options{
		"a port needs a number of paths":                                            {Port: 80},
		"the number of paths must be from 2 to 32":                                  {Paths: 33},
		"the port must be from 1 to 65535":                                          {Paths: 2, Port: 65536},
		"the count must be at most 1000 with several paths":                         {Paths: 2, Count: 1001},
		"the interval must be at least 1s with several paths":                       {Paths: 2, Interval: 999 * time.Millisecond},
		"count and interval must not add up to more than 1h0m0s with several paths": {Paths: 2, Count: 100, Interval: time.Minute},
	} {
		o.Target = addr(1)
		if err := o.Validate(); err == nil || err.Error() != want {
			t.Errorf("%+v: got %v, want %s", o, err, want)
		}
	}
}

// TestFlowsOnSockets sends real packets to this machine. That they keep to their paths is
// tested in test/topology.
func TestFlowsOnSockets(t *testing.T) {
	testutil.RequireNamespace(t)
	for _, target := range []string{"127.0.0.1", "::1"} {
		server, err := net.Listen("tcp", net.JoinHostPort(target, "0"))
		if err != nil {
			t.Fatal(err)
		}
		accepted := make(chan struct{}, 100)
		go func() {
			for {
				if _, err := server.Accept(); err != nil {
					return
				}
				accepted <- struct{}{}
			}
		}()
		t.Cleanup(func() {
			half := 0 // connections that wait for the end of the handshake
			for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
				b, err := os.ReadFile(file)
				if err != nil {
					t.Error(err)
				}
				half += strings.Count(string(b), " 03 ")
			}
			if err := server.Close(); err != nil || len(accepted)+half > 0 {
				t.Errorf("%d connections, %d half-open, %v", len(accepted), half, err)
			}
		})
		a, _ := server.Addr().(*net.TCPAddr)
		for what, port := range map[string]int{"open": a.Port, "closed": 1} {
			t.Run(what+" "+target, func(t *testing.T) {
				t.Parallel()
				var l Flows
				o := Options{Target: netip.MustParseAddr(target), Paths: 3, Port: port, Count: 3}
				if err := Run(t.Context(), o, func(r Result) error { l.Add(r); return nil }); err != nil {
					t.Fatal(err)
				}
				if len(l.All()) != 3 {
					t.Fatalf("%d flows", len(l.All()))
				}
				for _, f := range l.All() {
					if f.Stats.Sent != 3 || f.Stats.Received != 3 || len(f.Path()) > 0 {
						t.Errorf("%+v", f)
					}
				}
			})
		}
	}
}

// TestFlowSocket: other traffic stays away from the socket, nobody else gets the port, and
// only the destination answers.
func TestFlowSocket(t *testing.T) {
	testutil.RequireNamespace(t)
	o := Options{Target: netip.MustParseAddr("127.0.0.1"), Paths: 2, Port: 1}
	opened, err := openFlows(o)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.close()
	s, _ := opened.(*flowSocket)
	if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", s.ports[1])); err == nil {
		t.Errorf("somebody else can take the port: %v", l.Close())
	}

	var code [100]unix.SockFilter
	size := uint32(len(code))
	c, err := s.raw.(*net.IPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var errno unix.Errno
	if err := c.Control(func(fd uintptr) { // SO_ATTACH_FILTER reads it as well
		_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, uintptr(unsafe.Pointer(&code)), uintptr(unsafe.Pointer(&size)), 0)
	}); err != nil || errno != 0 || size == 0 {
		t.Fatalf("no filter: %v, %v", err, errno)
	}
	var program []bpf.Instruction
	for _, i := range code[:size] {
		program = append(program, bpf.RawInstruction{Op: i.Code, Jt: i.Jt, Jf: i.Jf, K: i.K}.Disassemble())
	}
	vm, err := bpf.NewVM(program)
	if err != nil {
		t.Fatal(err)
	}
	// forge returns what the destination would answer.
	forge := func(source string, port, to int) []byte {
		f := &flowSocket{source: netip.MustParseAddr(source), target: o.Target, ports: []int{port}, port: to, base: []uint32{0}}
		b := f.syn(0, 0, 64)
		b[33] = tcpSYN | tcpACK
		binary.BigEndian.PutUint32(b[28:], s.base[1]+1)
		return b
	}
	for _, x := range []struct {
		port, to int
		pass     bool
	}{{1, s.ports[0], true}, {1, s.ports[1], true}, {1, 179, false}, {179, s.ports[1], false}} {
		if n, err := vm.Run(forge("127.0.0.1", x.port, x.to)); err != nil || n > 0 != x.pass {
			t.Errorf("port %d to %d: %d bytes, %v", x.port, x.to, n, err)
		}
	}

	for _, from := range []string{"127.0.0.2", "127.0.0.1"} {
		if _, err := s.raw.WriteTo(forge(from, 1, s.ports[1]), &net.IPAddr{IP: o.Target.AsSlice()}); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case a := <-s.answers():
		if a.From != o.Target || a.flow != 1 {
			t.Errorf("got %+v", a)
		}
	case <-time.After(5 * time.Second):
		t.Error("no answer")
	}
}

// TestSegment: what else arrives on the port is no answer, and a mere ACK belongs to the
// newest probe.
func TestSegment(t *testing.T) {
	s := &flowSocket{target: addr(4), source: addr(1), port: 443, ports: []int{40000, 40001}, base: []uint32{7, 0xffffffff}}
	answer := func(from, to byte, flags byte) []byte {
		b := make([]byte, 20)
		copy(b, []byte{1, from, 0x9c, to, 0, 0, 0, 0, 0, 0, 0, 5, 0x50, flags}) // acknowledges 5
		return b
	}
	for _, x := range []struct {
		b    []byte
		ok   bool
		want flowAnswer
	}{
		{answer(0xbb, 0x41, tcpSYN|tcpACK), true, flowAnswer{flow: 1, n: 5, Result: Result{Kind: Reply}}},
		{answer(0xbb, 0x41, tcpRST|tcpACK), true, flowAnswer{flow: 1, n: 5, Result: Result{Kind: Reply, Detail: "port closed"}}},
		{answer(0xbb, 0x41, tcpACK), true, flowAnswer{flow: 1, n: 5, newest: true, Result: Result{Kind: Reply}}},
		{answer(0xbb, 0x41, tcpSYN), false, flowAnswer{}},
		{answer(0xbb, 0x42, tcpSYN|tcpACK), false, flowAnswer{}},
		{answer(0xba, 0x41, tcpSYN|tcpACK), false, flowAnswer{}},
		{append(answer(0xbb, 0x41, tcpSYN|tcpACK)[:8:8], 0, 1, 0, 0, 0x50, tcpSYN|tcpACK, 0, 0, 0, 0, 0, 0), false, flowAnswer{}}, // never sent
		{[]byte{1, 0xbb}, false, flowAnswer{}},
	} {
		if got, ok := s.segment(x.b); ok != x.ok || ok && fmt.Sprint(got) != fmt.Sprint(x.want) {
			t.Errorf("%v: got %+v, %v", x.b, got, ok)
		}
	}
	// Routers need not quote more than 8 bytes behind the IP header.
	m, err := (&icmp.Message{Type: ipv4.ICMPTypeTimeExceeded, Body: &icmp.TimeExceeded{Data: s.syn(0, 300, 3)[:28]}}).Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := s.report(m); !ok || got.flow != 0 || got.n != 300 || got.Kind != Exceeded {
		t.Errorf("got %+v, %v", got, ok)
	}
}

func TestPathsEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		p := &twoPaths{out: make(chan flowAnswer, 10), sent: map[[2]int]int{}}
		if err := runFlows(ctx, Options{Target: addr(4), Paths: 2, Hops: 30, Count: 1000, Interval: time.Second, Timeout: flowTimeout}, p, func(Result) error { return nil }); err != nil || !p.closed {
			t.Errorf("got %v, closed %v", err, p.closed)
		}
		gone := errors.New("the client is gone")
		p = &twoPaths{out: make(chan flowAnswer, 10), sent: map[[2]int]int{}}
		if err := runFlows(t.Context(), Options{Target: addr(4), Paths: 2, Hops: 30, Count: 1000, Interval: time.Second, Timeout: flowTimeout}, p, func(Result) error { return gone }); !errors.Is(err, gone) {
			t.Errorf("got %v", err)
		}
	})
}
