// Package telemetry ships logs and metrics to other systems.
package telemetry

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/metrics"
)

// Config is the desired set of destinations.
type Config struct {
	Hostname   string
	BufferSize int // of the log
	Syslog     []Syslog
	Loki       []Loki
	Prometheus []RemoteWrite
}

// Exporter runs one task for each destination. Tasks whose settings do not
// change are not disturbed by Configure.
type Exporter struct {
	Buffer  *logs.Buffer
	Collect func(ctx context.Context) *metrics.Set
	Log     *slog.Logger

	mu    sync.Mutex
	tasks map[string]*task
}

type task struct {
	settings any
	stop     context.CancelFunc
	done     chan struct{}
	pos      uint64 // of the next log message; valid after done
}

// Configure starts and stops tasks.
func (x *Exporter) Configure(c Config) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.Buffer.Resize(c.BufferSize)
	want := map[string]any{}
	for _, s := range c.Syslog {
		s.Hostname = c.Hostname
		want["syslog "+s.Name] = s
	}
	for _, l := range c.Loki {
		l.Hostname = c.Hostname
		want["loki "+l.Name] = l
	}
	for _, r := range c.Prometheus {
		r.Hostname = c.Hostname
		want["remote-write "+r.Name] = r
	}
	if x.tasks == nil {
		x.tasks = map[string]*task{}
	}
	positions := map[string]uint64{}
	for name, t := range x.tasks {
		if !reflect.DeepEqual(t.settings, want[name]) {
			t.stop()
			<-t.done
			positions[name] = t.pos
			delete(x.tasks, name)
		}
	}
	for name, settings := range want {
		if x.tasks[name] == nil {
			x.tasks[name] = x.start(name, settings, max(positions[name], 1))
		}
	}
}

func (x *Exporter) start(name string, settings any, pos uint64) *task {
	ctx, stop := context.WithCancel(context.Background())
	t := &task{settings: settings, stop: stop, done: make(chan struct{}), pos: pos}
	log := x.Log.With("destination", name)
	go func() {
		defer close(t.done)
		switch s := settings.(type) {
		case Syslog:
			c := &syslogConn{Syslog: s}
			defer c.close()
			t.pos = shipLogs(ctx, x.Buffer, s.filter(), pos, c.send, log)
		case Loki:
			t.pos = shipLogs(ctx, x.Buffer, s.filter(), pos, s.send, log)
		case RemoteWrite:
			shipMetrics(ctx, s, x.Collect, log)
		}
	}()
	return t
}

// Selection says which messages a destination gets.
type Selection struct {
	Level   logs.Level
	Sources []string
}

func (s Selection) filter() logs.Filter { return logs.Filter{Level: s.Level, Sources: s.Sources} }

const (
	batchSize  = 500
	batchDelay = time.Second // gives messages time to gather
	maxPause   = time.Minute
	// refusedAgain is how often to say that a destination refuses data.
	refusedAgain = 10 * time.Minute
)

// firstPause is how long to wait after the first failure. Changed in tests.
var firstPause = time.Second

// permanent marks errors that trying again does not help against.
type permanent struct{ error }

func (p permanent) Unwrap() error { return p.error }

// retry calls send until it succeeds, fails for good, or ctx ends. It logs
// when a destination stops working and when it works again, but not every
// attempt: these messages are shipped as well.
func retry(ctx context.Context, log *slog.Logger, refused *time.Time, send func(context.Context) error) {
	failed := false
	for pause := firstPause; ; pause = min(2*pause, maxPause) {
		err := send(ctx)
		var final permanent
		switch {
		case ctx.Err() != nil:
			return
		case errors.As(err, &final):
			// This message is sent as well. If it is refused, too, that must
			// not make another one.
			if time.Since(*refused) > refusedAgain {
				log.Error("refused, data is lost", "error", err)
				*refused = time.Now()
			}
			return
		case err == nil:
			if failed {
				log.Info("works again")
			}
			return
		case !failed:
			failed = true
			log.Warn("does not work, trying again", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

// shipLogs sends messages from pos on until ctx ends and returns the position
// after the last one. The buffer is the queue: what it forgets while a
// destination does not work is lost.
func shipLogs(ctx context.Context, b *logs.Buffer, f logs.Filter, pos uint64, send func(context.Context, []logs.Entry) error, log *slog.Logger) uint64 {
	var refused time.Time
	for {
		entries, next, lost, err := b.Next(ctx, f, pos, batchSize)
		if err != nil {
			return pos
		}
		if lost > 0 && pos > 1 {
			log.Warn("messages were overwritten before they could be sent", "count", lost)
		}
		if len(entries) > 0 {
			retry(ctx, log, &refused, func(ctx context.Context) error { return send(ctx, entries) })
		}
		if ctx.Err() != nil {
			return pos // possibly sent twice, but not lost
		}
		pos = next
		if len(entries) < batchSize {
			select {
			case <-ctx.Done():
				return pos
			case <-time.After(batchDelay):
			}
		}
	}
}
