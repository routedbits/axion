package api_test

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jvoss/axion/internal/api"
	"github.com/jvoss/axion/internal/client"
)

func TestListeners(t *testing.T) {
	cert, fp, err := api.Certificate(filepath.Join(t.TempDir(), "tls.pem"))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	inside, proceed := make(chan bool), make(chan bool)
	srv := api.HTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			inside <- true
			<-proceed
		}
		_, _ = io.WriteString(w, "hello")
	}), log)
	l := &api.Listeners{Server: srv, TLS: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}, Log: log}
	t.Cleanup(func() { _ = srv.Close() })

	const a, b = "127.0.0.1:18443", "127.0.0.1:18444"
	get := func(addr, fp, path string) (string, error) {
		return client.Get[string](context.Background(), client.Remote(addr, fp), path, nil)
	}
	if err := l.Listen([]string{a}); err != nil {
		t.Fatal(err)
	}
	if got, err := get(a, strings.ToUpper(fp), "/"); got != "hello" || err != nil {
		t.Errorf("%q, %v", got, err)
	}
	if _, err := get(a, "0000", "/"); err == nil || !strings.Contains(err.Error(), fp) {
		t.Errorf("wrong certificate accepted: %v", err)
	}

	// A request that moves the listener must still be answered.
	done := make(chan error)
	go func() { _, err := get(a, fp, "/slow"); done <- err }()
	<-inside
	if err := l.Listen([]string{b}); err != nil {
		t.Fatal(err)
	}
	proceed <- true
	if err := <-done; err != nil {
		t.Errorf("running request was cut off: %v", err)
	}
	if _, err := get(b, fp, "/"); err != nil {
		t.Error(err)
	}
	if _, err := get(a, fp, "/"); err == nil {
		t.Error("the old address still answers")
	}
	// An address that is not on this machine yet is fine, nonsense is not.
	if err := l.Listen([]string{b, "192.0.2.77:18445"}); err != nil {
		t.Error(err)
	}
	if err := l.Listen([]string{"127.0.0.1:99999"}); err == nil {
		t.Error("bad port accepted")
	}
}

func TestCertificateIsKept(t *testing.T) {
	file := filepath.Join(t.TempDir(), "tls.pem")
	_, first, err1 := api.Certificate(file)
	_, second, err2 := api.Certificate(file)
	if err1 != nil || err2 != nil || first != second {
		t.Error(first, second, err1, err2)
	}
	if err := os.WriteFile(file, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := api.Certificate(file); err == nil {
		t.Error("damaged file accepted")
	}
	if _, _, err := api.Certificate("/nonexistent/tls.pem"); err == nil {
		t.Error("unwritable directory accepted")
	}
}
