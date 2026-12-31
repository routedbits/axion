package daemon

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSupervise(t *testing.T) {
	file := filepath.Join(t.TempDir(), "starts")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Fails twice, then stays.
		supervise(ctx, slog.New(slog.DiscardHandler), time.Millisecond, "sh", func() []string {
			return []string{"-c", `echo x >>"$0"; [ $(wc -l <"$0") -ge 3 ] || exit 1; exec sleep 60`, file}
		})
	}()
	starts := func() int {
		b, _ := os.ReadFile(file)
		return strings.Count(string(b), "x")
	}
	for end := time.Now().Add(5 * time.Second); starts() < 3 && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
	}
	time.Sleep(50 * time.Millisecond)
	if n := starts(); n != 3 {
		t.Errorf("%d starts, want 3", n)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("does not stop its program")
	}
}
