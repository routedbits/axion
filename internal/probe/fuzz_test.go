package probe

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/routedbits/axion/test/fuzz"
)

// Anybody can send these packets.
func FuzzAnswer(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 0, 7, 0, 1}, true)
	f.Add([]byte{3, 4, 0, 0, 0, 0, 5, 0xdc, 0x45, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 7, 0, 1}, true)
	f.Add([]byte{129, 0, 0, 0, 0, 7, 0, 1}, false)
	tooBig := append([]byte{2, 0, 0, 0, 0, 0, 5, 0, 0x60, 0, 0, 0, 0, 8, protocolV6, 64}, make([]byte, 32)...)
	f.Add(append(tooBig, 128, 0, 0, 0, 0, 7, 0, 1), false)
	f.Fuzz(func(t *testing.T, b []byte, is4 bool) {
		fuzz.Limit(t)
		for _, target := range []netip.Addr{addr(1), wire6} {
			flows := &flowSocket{target: target, port: 443, ports: []int{40000, 40001}, base: []uint32{1, 2}}
			for _, read := range []func([]byte) (flowAnswer, bool){flows.segment, flows.report} {
				if a, ok := read(b); ok && (a.flow < 0 || a.flow > 1 || a.Kind == "") {
					t.Errorf("%+v", a)
				}
			}
		}
		if a, ok := parse(b, is4, 7); ok && a.Kind == "" {
			t.Fatalf("%+v", a)
		}
	})
}

// scripted is a path that does what the input says, three bytes for each probe.
type scripted struct {
	script []byte
	out    chan answer
	probes int
}

func (s *scripted) answers() <-chan answer { return s.out }
func (*scripted) close()                   {}
func (s *scripted) send(seq uint16, _, _ int) error {
	s.probes++
	if len(s.script) < 3 {
		return nil
	}
	kind, mtu := s.script[0], int(binary.BigEndian.Uint16(s.script[1:]))
	s.script = s.script[3:]
	a := answer{seq: seq, at: time.Now(), Result: Result{Kind: Reply, From: addr(9)}}
	switch kind % 4 {
	case 0:
		return nil
	case 1, 2:
		a.Result = Result{Kind: Unreachable, Detail: packetTooBig, From: addr(int(kind)), MTU: mtu}
	}
	s.out <- a
	return nil
}

// Whatever routers report, the search ends, slowly enough, and is not contradictory.
func FuzzSearch(f *testing.F) {
	f.Add([]byte{1, 5, 0xdb, 3, 0, 0, 3, 0, 0, 1, 5, 0xda, 2, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, script []byte) {
		fuzz.Limit(t)
		synctest.Test(t, func(t *testing.T) {
			o := Options{Target: addr(9)}
			if err := o.Validate(); err != nil {
				t.Fatal(err)
			}
			s, began := &scripted{script: script, out: make(chan answer, 1)}, time.Now()
			p, err := searchMTU(context.Background(), o, s, 9000, searchTime, func(Result) error { return nil })
			took := time.Since(began)
			if err != nil || took > searchTime || took < time.Duration(s.probes-1)*probeGap || s.probes > 400 || len(p.Limits) > maxLimits ||
				p.Reached != (p.MTU > 0) || p.TooLarge > 0 && p.TooLarge <= p.MTU || p.Complete && p.Reached && p.MTU != 9000 && p.TooLarge != p.MTU+1 {
				t.Fatalf("%d probes in %v: %+v, %v", s.probes, took, p, err)
			}
		})
	})
}
