package gateway

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/probe"
)

// TestRunsAgain: after a restart of this part, the same gateways are watched.
func TestRunsAgain(t *testing.T) {
	tr, asked := New(quiet), atomic.Int32{}
	tr.Probe = func(ctx context.Context, _ probe.Options, _ func(probe.Result) error) error {
		asked.Add(1)
		<-ctx.Done()
		return nil
	}
	tr.Configure([]Check{{Address: netip.MustParseAddr("192.0.2.1"), Interval: time.Second, Failures: 3, Successes: 3}})
	for i := range int32(2) {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { tr.Run(ctx); close(done) }()
		eventually(t, "nobody is asked", func() bool { return asked.Load() == i+1 })
		cancel()
		<-done
	}
}
