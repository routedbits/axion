package telemetry

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestCredentialsAreNotRedirected(t *testing.T) {
	var got atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { got.Add(1) }))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer srv.Close()
	e := Endpoint{URL: srv.URL, BearerToken: "secret"}
	if err := e.post(t.Context(), "/x", []byte("x")); err == nil || got.Load() != 0 {
		t.Errorf("err %v, %d requests at the other server", err, got.Load())
	}
}

// The message about a refusal is refused as well, and so on.
func TestRefusalsDoNotFillTheLog(t *testing.T) {
	var count counter
	var refused time.Time
	for range 10 {
		retry(t.Context(), slog.New(&count), &refused, func(context.Context) error { return permanent{context.Canceled} })
	}
	if count.n != 1 {
		t.Errorf("logged %d times", count.n)
	}
}

type counter struct{ n int }

func (*counter) Enabled(context.Context, slog.Level) bool    { return true }
func (c *counter) Handle(context.Context, slog.Record) error { c.n++; return nil }
func (c *counter) WithAttrs([]slog.Attr) slog.Handler        { return c }
func (c *counter) WithGroup(string) slog.Handler             { return c }
