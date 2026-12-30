//go:build e2e

package e2e

import (
	"encoding/binary"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/clock"
	"github.com/routedbits/axion/internal/logs"
)

// serveTime is an NTP server with the time of the host.
func serveTime(l net.PacketConn) {
	in := make([]byte, 100)
	for {
		n, from, err := l.ReadFrom(in)
		if err != nil {
			return
		}
		if n < 48 {
			continue
		}
		out := make([]byte, 48)
		out[0], out[1] = 4<<3|4, 1
		copy(out[24:32], in[40:48])
		now := time.Now()
		for _, at := range []int{32, 40} {
			binary.BigEndian.PutUint32(out[at:], uint32(now.Unix()+2208988800))
			binary.BigEndian.PutUint32(out[at+4:], uint32(int64(now.Nanosecond())<<32/int64(time.Second)))
		}
		_, _ = l.WriteTo(out, from)
	}
}

// TestClock boots with a clock that is two years late.
func TestClock(t *testing.T) {
	const port = "18496"
	l, err := net.ListenPacket("udp", "127.0.0.1:123") // 10.0.2.2 for the router
	check(t, err)
	defer func() { _ = l.Close() }()
	go serveTime(l)
	late := time.Now().AddDate(-2, 0, 0).UTC().Format("2006-01-02T15:04:05")
	v := boot(t, args(drive(installed(t)), nic(port), []string{"-rtc", "base=" + late})...)
	v.configure(management("clock1"))
	c := remote(t, port)
	state := func() clock.Status {
		s, err := client.Get[clock.Status](ctx, c, "/v1/system/clock", nil)
		check(t, err)
		return s
	}
	if d := time.Since(state().Now); d < 24*time.Hour {
		t.Fatalf("the clock is only %v late, this tests nothing", d)
	}
	// By hand, without NTP.
	near := time.Now().Add(-time.Hour)
	if err := c.Do(ctx, "POST", "/v1/system/clock", nil, api.ClockRequest{Time: near.UTC().Format(time.DateTime)}, nil); err != nil {
		t.Fatal(err)
	}
	if d := state().Now.Sub(near).Abs(); d > 10*time.Second {
		t.Errorf("set by hand, it is off by %v", d)
	}
	hardware, err := client.Get[[]logs.Entry](ctx, c, "/v1/logs", url.Values{"match": {"hardware clock keeps"}})
	if err != nil || len(hardware) > 0 {
		t.Errorf("the hardware clock was not set: %+v, %v", hardware, err)
	}
	check(t, c.Load(ctx, "text", "merge", strings.NewReader("system { ntp { server 10.0.2.2; } }")))
	check(t, c.Commit(ctx, api.CommitRequest{}))
	var s clock.Status
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(time.Second) {
		if s = state(); s.Synchronized {
			break
		}
	}
	if d := time.Since(s.Now).Abs(); !s.Synchronized || d > time.Second {
		t.Errorf("off by %v: %+v", d, s)
	}
	// Small differences go another way, through the speed of the clock.
	time.Sleep(70 * time.Second)
	if s = state(); s.Problem != "" || s.Offset.Abs() > 128*time.Millisecond {
		t.Errorf("later: %+v", s)
	}
	t.Logf("%+v", s)
}
