package nat64

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// root plays the process with the rights.
type root struct {
	running bool
	clients int
	largest int
	stopped int
	idle    []time.Duration
	err     error
}

func (r *root) StartNAT64(Options) error { r.running = true; return r.err }
func (r *root) StopNAT64() error         { r.running = false; r.stopped++; return r.err }
func (r *root) ForgetNAT64(idle time.Duration) (Status, error) {
	r.idle = append(r.idle, idle)
	return Status{Clients: r.clients, Limit: 100, Largest: r.largest, Share: 25}, r.err
}
func (r *root) NAT64Clients() ([]Client, error) { return []Client{{Idle: 1}}, r.err }

func TestManager(t *testing.T) {
	proc := t.TempDir()
	dir := filepath.Join(proc, "sys/net/netfilter")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, n := range map[string]string{"nf_conntrack_count": "900\n", "nf_conntrack_max": "1000\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		r, log := &root{clients: 10}, &bytes.Buffer{}
		m := &Manager{System: r, Log: slog.New(slog.NewTextHandler(log, nil)), Proc: proc}
		ctx, cancel := context.WithCancel(t.Context())
		go m.Run(ctx)
		time.Sleep(time.Hour)
		if l, err := m.Clients(); err != nil || len(l) != 0 || len(r.idle) != 0 {
			t.Errorf("works without being configured: %v, %v, %v", l, err, r.idle)
		}
		// An earlier daemon may have left something behind, which only is so once.
		r.running = true
		for range 3 {
			if err := m.Configure(nil); err != nil || r.running || r.stopped != 1 {
				t.Error(err, r.stopped)
			}
		}
		time.Sleep(time.Second)
		if err := m.Configure(&Options{Prefix: WellKnown, Clients: 100}); err != nil || !r.running {
			t.Error(err)
		}
		time.Sleep(time.Second)
		if s, on := m.Status(); !on || s.Clients != 10 {
			t.Errorf("%+v, %v", s, on)
		}
		if got := log.String(); strings.Count(got, "table of connections is almost full") != 1 || strings.Contains(got, "as many clients") {
			t.Error(got)
		}
		r.clients, r.largest = 80, 19
		time.Sleep(3 * round)
		if got := log.String(); strings.Count(got, "level=WARN") != 3 || !strings.Contains(got, "a network has almost as many") || !strings.Contains(got, "network_clients=19 limit=25") || !strings.Contains(got, "as many clients as it may") {
			t.Error(got)
		}
		if n := len(r.idle); n != 4 || r.idle[1] != Idle || r.idle[3] != Patience {
			t.Errorf("forgets after %v", r.idle)
		}
		if s, on, err := m.Now(); err != nil || !on || s.Clients != 80 {
			t.Errorf("%+v, %v, %v", s, on, err)
		}
		if l, err := m.Clients(); err != nil || len(l) != 1 {
			t.Error(l, err)
		}
		r.err = errors.New("no")
		if _, _, err := m.Now(); err == nil {
			t.Error("an error was hidden")
		}
		if err := m.Configure(nil); err == nil {
			t.Error("an error was hidden")
		}
		time.Sleep(round)
		if !strings.Contains(log.String(), "cannot look after") {
			t.Error(log.String())
		}
		r.err = nil
		if err := m.Configure(nil); err != nil || r.running {
			t.Error(err)
		}
		if _, on, err := m.Now(); on || err != nil {
			t.Error("still on", err)
		}
		cancel()
	})
}
