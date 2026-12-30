package certs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/testutil"
)

const domain = "edge1.example.net"

// newManager returns a manager that stores in dir. Checks arrive at port.
func newManager(dir string, port int, c *http.Client) *Manager {
	return &Manager{Dir: dir, Log: slog.New(slog.DiscardHandler), HTTP: c, Listen: func(ctx context.Context) (net.Listener, error) {
		return (&net.ListenConfig{}).Listen(ctx, "tcp", fmt.Sprintf(":%d", port))
	}}
}

func selfSigned(t *testing.T, name string, from, until time.Time) (key *ecdsa.PrivateKey, der []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: from, NotAfter: until, IsCA: true, BasicConstraintsValid: true}
	if der, err = x509.CreateCertificate(rand.Reader, c, c, key.Public(), key); err != nil {
		t.Fatal(err)
	}
	return key, der
}

// pebble runs the test server of Let's Encrypt, which asks challengePort.
func pebble(t *testing.T, challengePort int, args ...string) (directory string, c *http.Client) {
	t.Helper()
	if _, err := exec.LookPath("pebble"); err != nil {
		t.Skip("needs pebble (make test)")
	}
	testutil.RequireNamespace(t)
	hosts, err := os.OpenFile("/etc/hosts", os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer hosts.Close()
	if _, err := hosts.WriteString("127.0.0.1 " + domain + "\n"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	key, der := selfSigned(t, "localhost", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	k, _ := x509.MarshalECPrivateKey(key)
	files := map[string][]byte{
		"cert.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"key.pem":  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: k}),
	}
	files["config.json"], _ = json.Marshal(map[string]any{"pebble": map[string]any{
		"listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
		"certificate": filepath.Join(dir, "cert.pem"), "privateKey": filepath.Join(dir, "key.pem"),
		"httpPort": challengePort, "tlsPort": 5001,
	}})
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("pebble", append([]string{"-config", filepath.Join(dir, "config.json")}, args...)...)
	cmd.Env = append(os.Environ(), "PEBBLE_VA_NOSLEEP=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	pool := x509.NewCertPool()
	ca, _ := x509.ParseCertificate(der)
	pool.AddCert(ca)
	c = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost"}}}
	directory = "https://127.0.0.1:14000/dir"
	for range 100 {
		if r, err := c.Get(directory); err == nil {
			_ = r.Body.Close()
			return directory, c
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("pebble does not answer")
	return "", nil
}

func wait(t *testing.T, m *Manager, what string, ok func(Status) bool) Status {
	t.Helper()
	for range 400 {
		if l := m.Status(); len(l) == 1 && ok(l[0]) {
			return l[0]
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s: %+v", what, m.Status())
	return Status{}
}

func TestLetsEncrypt(t *testing.T) {
	const port = 5002
	directory, c := pebble(t, port)
	dir := t.TempDir()
	m := newManager(dir, port, c)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	// Somebody else has the port: the reason is shown, and nothing is lost.
	busy, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		t.Fatal(err)
	}
	want := Request{Name: "web", Domains: []string{domain}, Email: "noc@example.net", Directory: directory}
	m.Configure([]Request{want})
	s := wait(t, m, "no failure", func(s Status) bool { return s.Error != "" })
	if !strings.Contains(s.Error, "in use") || time.Until(s.NextAttempt) < 10*time.Minute || m.Get("web", domain) != nil {
		t.Errorf("status %+v", s)
	}
	_ = busy.Close()
	if err := m.Renew("web"); err != nil {
		t.Fatal(err)
	}
	s = wait(t, m, "no certificate", func(s Status) bool { return s.Valid })
	if s.Error != "" || !strings.Contains(s.Issuer, "Pebble") || !s.NextAttempt.Before(s.NotAfter) {
		t.Errorf("status %+v", s)
	}
	if m.Get("web", domain) == nil || m.Get("web", "other.example.net") != nil || m.Get("web", "") != nil || m.Get("bogus", domain) != nil {
		t.Error("wrong selection")
	}
	if l, err := net.Listen("tcp", fmt.Sprintf(":%d", port)); err != nil {
		t.Errorf("the port is still open: %v", err)
	} else {
		_ = l.Close()
	}

	// After a restart it is still there, unless something else is wanted.
	again := newManager(dir, port, c)
	again.Configure([]Request{want})
	if l := again.Status(); !l[0].Valid || l[0].Fingerprint != s.Fingerprint {
		t.Errorf("after a restart: %+v", l)
	}
	changed := want
	changed.Domains = []string{domain, "www." + domain}
	again.Configure([]Request{changed})
	if l := again.Status(); l[0].Valid {
		t.Errorf("a certificate for other domains: %+v", l)
	}

	// A new one on request, with the same account.
	if err := m.Renew("web"); err != nil {
		t.Fatal(err)
	}
	wait(t, m, "not renewed", func(n Status) bool { return n.Valid && n.Fingerprint != s.Fingerprint })
	if accounts, _ := filepath.Glob(filepath.Join(dir, "account-*")); len(accounts) != 1 {
		t.Errorf("accounts: %v", accounts)
	}

	// What the server says about a failure reaches the user.
	m.Configure([]Request{{Name: "web", Domains: []string{"nowhere.example.net"}, Directory: directory}})
	s = wait(t, m, "no failure", func(s Status) bool { return s.Error != "" })
	if !strings.Contains(s.Error, "nowhere.example.net") {
		t.Errorf("error %q", s.Error)
	}
	if err := m.Renew("bogus"); !errors.Is(err, ErrUnknown) {
		t.Errorf("err = %v", err)
	}
}

func TestRenewalTime(t *testing.T) {
	now := time.Now()
	for _, tt := range []struct {
		from, until time.Duration
		want        time.Duration // from now
	}{
		{0, 90 * 24 * time.Hour, 60 * 24 * time.Hour},
		{0, 6 * 24 * time.Hour, 4 * 24 * time.Hour},
		{-80 * 24 * time.Hour, 10 * 24 * time.Hour, -20 * 24 * time.Hour},
	} {
		key, der := selfSigned(t, domain, now.Add(tt.from), now.Add(tt.until))
		k, _ := x509.MarshalECPrivateKey(key)
		cert, err := stored{Key: k, Chain: [][]byte{der}}.certificate()
		if err != nil {
			t.Fatal(err)
		}
		e := &entry{cert: cert}
		if got := e.due().Sub(now); got < tt.want-time.Minute || got > tt.want+time.Minute {
			t.Errorf("%v to %v: due in %v, want %v", tt.from, tt.until, got, tt.want)
		}
		if e.next = now.Add(100 * 24 * time.Hour); !e.due().Equal(e.next) {
			t.Error("does not wait after a failure")
		}
	}
}

func TestDamagedFiles(t *testing.T) {
	dir := t.TempDir()
	m := newManager(dir, 0, http.DefaultClient)
	r := Request{Name: "web", Domains: []string{domain}, Directory: "https://127.0.0.1:1/dir"}
	for _, text := range []string{"garbage", "{}", `{"directory":"https://127.0.0.1:1/dir","domains":["edge1.example.net"]}`} {
		if err := os.WriteFile(m.file("web"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		m.Configure(nil)
		m.Configure([]Request{r})
		if l := m.Status(); len(l) != 1 || l[0].Valid {
			t.Errorf("%s: %+v", text, l)
		}
	}
}
