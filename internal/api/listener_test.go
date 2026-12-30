package api_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/certs"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/testutil"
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

// TestCertificateForAnAddress: clients that connect by address send no name.
func TestCertificateForAnAddress(t *testing.T) {
	leaf, _, _, key := testutil.Certificate(t, time.Now().Add(time.Hour), "127.0.0.1")
	pair, err := certs.Pair(leaf, key)
	if err != nil {
		t.Fatal(err)
	}
	m := &certs.Manager{Dir: t.TempDir(), Log: slog.New(slog.DiscardHandler)}
	m.Configure([]certs.Request{{Name: "own", Chain: leaf, Key: key}})
	srv := api.HTTPServer(http.NotFoundHandler(), m.Log)
	t.Cleanup(func() { _ = srv.Close() })
	l := &api.Listeners{Server: srv, Certificates: m.Get, Log: m.Log}
	l.UseCertificate("own")
	if err := l.Listen([]string{"127.0.0.1:18448", "127.0.0.2:18448"}); err != nil {
		t.Fatal(err)
	}
	c, err := tls.Dial("tcp", "127.0.0.1:18448", &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !c.ConnectionState().PeerCertificates[0].Equal(pair.Leaf) {
		t.Error("another certificate")
	}
	if _, err := tls.Dial("tcp", "127.0.0.2:18448", &tls.Config{InsecureSkipVerify: true}); err == nil {
		t.Error("the certificate is not for this address")
	}
}

// TestPublicCertificate has a server with an own and a public certificate.
func TestPublicCertificate(t *testing.T) {
	own, ownPrint, err := api.Certificate(filepath.Join(t.TempDir(), "own.pem"))
	if err != nil {
		t.Fatal(err)
	}
	public, publicPrint, err := api.Certificate(filepath.Join(t.TempDir(), "public.pem"))
	if err != nil {
		t.Fatal(err)
	}
	find := func(name, server string) *tls.Certificate {
		if name == "web" && server == "r1.example.net" {
			return &public
		}
		return nil
	}
	log := slog.New(slog.DiscardHandler)
	srv := api.HTTPServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hello") }), log)
	t.Cleanup(func() { _ = srv.Close() })
	const secure, optional = "127.0.0.1:18446", "127.0.0.1:18447"
	l := &api.Listeners{Server: srv, TLS: &tls.Config{Certificates: []tls.Certificate{own}, MinVersion: tls.VersionTLS13}, Certificates: find, Log: log}
	plain := &api.Listeners{Server: srv, Certificates: find, Log: log}
	apply := func(certificate string) {
		t.Helper()
		l.UseCertificate(certificate)
		plain.UseCertificate(certificate)
		if err := errors.Join(l.Listen([]string{secure}), plain.Listen([]string{optional})); err != nil {
			t.Fatal(err)
		}
	}
	// seen returns the fingerprint of the certificate for a name.
	seen := func(address, name string) string {
		c, err := tls.Dial("tcp", address, &tls.Config{ServerName: name, InsecureSkipVerify: true})
		if err != nil {
			return err.Error()
		}
		defer c.Close()
		sum := sha256.Sum256(c.ConnectionState().PeerCertificates[0].Raw)
		return hex.EncodeToString(sum[:])
	}

	apply("")
	if got := seen(secure, "r1.example.net"); got != ownPrint {
		t.Errorf("not configured: %s", got)
	}
	if r, err := http.Get("http://" + optional); err != nil {
		t.Errorf("without a certificate it is plain HTTP: %v", err)
	} else {
		_ = r.Body.Close()
	}

	apply("web")
	for _, tt := range []struct{ address, name, want string }{
		{secure, "r1.example.net", publicPrint},
		{secure, "other.example.net", ownPrint},
		{secure, "", ownPrint},
		{optional, "r1.example.net", publicPrint},
		{optional, "other.example.net", "remote error: tls: "},
	} {
		if got := seen(tt.address, tt.name); !strings.HasPrefix(got, tt.want) {
			t.Errorf("%s %q: got %s, want %s", tt.address, tt.name, got, tt.want)
		}
	}
	// Those who pinned the own certificate still get it, whatever the name.
	if _, err := client.Get[string](context.Background(), client.Remote(secure, ownPrint), "/", nil); err != nil {
		t.Error(err)
	}
	// Without a fingerprint, the authority must be known.
	if _, err := client.Get[string](context.Background(), client.Remote(secure, ""), "/", nil); err == nil || !strings.Contains(err.Error(), "fingerprint "+ownPrint) {
		t.Errorf("an unknown authority must be refused, with its fingerprint: %v", err)
	}
}
