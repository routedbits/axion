package clock

import (
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// server is an NTP server whose clock differs from ours.
type server struct {
	conn net.PacketConn

	mu     sync.Mutex
	ahead  time.Duration
	header [4]byte // leap and mode, stratum
	forge  bool    // answers with another nonce first
	silent bool
}

func newServer(t *testing.T, ahead time.Duration) *server {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	s := &server{conn: c, ahead: ahead, header: [4]byte{4<<3 | 4, 2}}
	go s.run()
	return s
}

func put(b []byte, t time.Time) {
	binary.BigEndian.PutUint32(b, uint32(t.Unix()+epoch))
	binary.BigEndian.PutUint32(b[4:], uint32(int64(t.Nanosecond())<<32/int64(time.Second)))
}

func (s *server) run() {
	in := make([]byte, 100)
	for {
		n, from, err := s.conn.ReadFrom(in)
		if err != nil {
			return
		}
		s.mu.Lock()
		out := make([]byte, size)
		copy(out, s.header[:])
		now := time.Now().Add(s.ahead)
		put(out[32:], now)
		put(out[40:], now)
		if s.forge {
			_, _ = s.conn.WriteTo(out, from)
		}
		copy(out[24:32], in[40:48])
		if n == size && !s.silent {
			_, _ = s.conn.WriteTo(out, from)
		}
		s.mu.Unlock()
	}
}

// watch records what happens to the clock.
type watch struct {
	mu    sync.Mutex
	slews []time.Duration
	steps []time.Duration
	saved time.Time
}

func (w *watch) Save(t time.Time) error { w.saved = t; return nil }

func (w *watch) Slew(d time.Duration, _ int, _ time.Duration) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.slews = append(w.slews, d)
	return nil
}

func (w *watch) Step(d time.Duration) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.steps = append(w.steps, d)
	return nil
}

// newClient knows the servers as names a, b, c...
func newClient(servers ...*server) (*Client, *watch, []string) {
	w, names := &watch{}, []string{}
	addresses := map[string]string{}
	for i, s := range servers {
		name, ip := string(rune('a'+i)), net.IPv4(192, 0, 2, byte(i)).String()
		names = append(names, name)
		addresses[name], addresses[net.JoinHostPort(ip, port)] = ip, s.conn.LocalAddr().String()
	}
	c := &Client{Log: slog.New(slog.DiscardHandler), Kernel: w,
		Lookup: func(_ context.Context, n string) ([]string, error) {
			if a := addresses[n]; a != "" {
				return []string{a}, nil
			}
			return nil, errors.New("no such host")
		},
		Dial: func(ctx context.Context, instance, network, a string) (net.Conn, error) {
			if instance != "mgmt" {
				return nil, errors.New("wrong instance")
			}
			return (&net.Dialer{}).DialContext(ctx, network, addresses[a])
		}}
	return c, w, names
}

func near(d, want time.Duration) bool { return (d - want).Abs() < 50*time.Millisecond }

func TestFollowsServers(t *testing.T) {
	good, liar := newServer(t, 20*time.Millisecond), newServer(t, time.Hour)
	good2 := newServer(t, 20*time.Millisecond)
	good.forge = true
	c, w, names := newClient(good, liar, good2)
	c.Configure(names, "mgmt")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	var s Status
	for range 200 {
		if s = c.Status(); s.Synchronized {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !s.Synchronized || !s.Configured || !near(s.Offset, 20*time.Millisecond) || s.Problem != "" || len(s.Sources) != 3 || !s.Sources[0].Selected || s.Sources[1].Selected || s.Sources[0].Stratum != 2 {
		t.Fatalf("status %+v", s)
	}
	w.mu.Lock()
	if len(w.slews) != 1 || !near(w.slews[0], 20*time.Millisecond) || len(w.steps) != 0 {
		t.Errorf("corrected by %v, set by %v", w.slews, w.steps)
	}
	w.mu.Unlock()
	c.Configure(nil, "")
	if s := c.Status(); s.Synchronized || s.Configured || s.Problem == "" {
		t.Errorf("without servers: %+v", s)
	}
}

func TestSetsAWrongClock(t *testing.T) {
	s := newServer(t, -5*365*24*time.Hour)
	c, w, names := newClient(s)
	c.Configure(names, "mgmt")
	ask := func() error { _, err := c.round(context.Background(), names, "mgmt", minPoll); return err }
	if err := ask(); err != nil || len(w.steps) != 1 || !near(w.steps[0], s.ahead) {
		t.Fatalf("set by %v, %v", w.steps, err)
	}
	// Once it is right, a single strange answer does not count.
	s.mu.Lock()
	s.ahead = time.Hour
	s.mu.Unlock()
	if err := ask(); err == nil || len(w.steps) != 1 {
		t.Errorf("set by %v, %v", w.steps, err)
	}
	if err := ask(); err != nil || len(w.steps) != 2 {
		t.Errorf("set by %v, %v", w.steps, err)
	}
}

func TestUselessServers(t *testing.T) {
	for want, change := range map[string]func(*server){
		"refuses":              func(s *server) { s.header[1] = 0 },
		"does not know":        func(s *server) { s.header[0] |= unsynced << 6 },
		"does not know the ti": func(s *server) { s.header[1] = 16 },
		"no answer":            func(s *server) { s.silent = true },
	} {
		s := newServer(t, 0)
		s.mu.Lock()
		change(s)
		s.mu.Unlock()
		c, w, names := newClient(s)
		c.Configure(names, "mgmt")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := c.round(ctx, names, "mgmt", minPoll)
		cancel()
		if err == nil || !strings.Contains(err.Error(), want) || len(w.slews)+len(w.steps) > 0 || c.Status().Problem == "" {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	a, b := newServer(t, 0), newServer(t, time.Minute)
	c, _, names := newClient(a, b)
	c.Configure(names, "mgmt")
	if _, err := c.round(context.Background(), names, "mgmt", minPoll); err == nil || !strings.Contains(err.Error(), "disagree") {
		t.Errorf("err = %v", err)
	}
	if _, err := c.round(context.Background(), []string{"bogus"}, "mgmt", minPoll); err == nil {
		t.Error("unknown name accepted")
	}
}

func TestTimestamps(t *testing.T) {
	for _, want := range []time.Time{time.Unix(1767000000, 500_000_000), time.Date(2040, 1, 2, 3, 4, 5, 250_000_000, time.UTC)} {
		b := make([]byte, 8)
		put(b, want)
		if got := timestamp(b); got.Sub(want).Abs() > time.Microsecond {
			t.Errorf("got %v, want %v", got, want)
		}
	}
}
