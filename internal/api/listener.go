package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/outbound"
)

// HTTPServer returns a server with limits that suit an exposed service.
func HTTPServer(h http.Handler, log *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           h,
		ConnContext:       withConn,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       time.Minute,
		WriteTimeout:      2 * time.Minute, // a commit may take a while
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
}

// Listeners opens and closes the sockets of an HTTP server while it runs.
// Connections survive the closing of their listener, so a commit that changes
// the address still gets its answer.
type Listeners struct {
	Server *http.Server
	TLS    *tls.Config // nil for plain HTTP
	Log    *slog.Logger
	// Certificates finds a certificate for a server name, or nil. TLS has the
	// one to use otherwise.
	Certificates func(name, server string) *tls.Certificate

	sockets     Sockets
	pool        pool
	certificate atomic.Pointer[string]
}

// UseCertificate selects the certificate for new connections; "" for the own
// one, or for none if TLS is optional.
func (l *Listeners) UseCertificate(name string) {
	old := l.certificate.Swap(&name)
	if l.TLS == nil && (old == nil || *old == "") != (name == "") {
		_ = l.sockets.Set(nil, nil) // the protocol changes
	}
}

// tls returns how to encrypt, or nil for not at all.
func (l *Listeners) tls() *tls.Config {
	name := l.certificate.Load()
	if l.TLS == nil && (name == nil || *name == "") {
		return nil
	}
	c := &tls.Config{MinVersion: tls.VersionTLS13}
	if l.TLS != nil {
		c = l.TLS.Clone()
	}
	c.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if name := l.certificate.Load(); name != nil && *name != "" {
			if cert := l.Certificates(*name, serverName(h)); cert != nil {
				return cert, nil
			}
		}
		if l.TLS == nil {
			return nil, errors.New("there is no certificate for this name yet")
		}
		return nil, nil // the own one
	}
	return c
}

// serverName is what the client has connected to. Without a name that is an
// address, which a certificate may have as well.
func serverName(h *tls.ClientHelloInfo) string {
	if h.ServerName != "" || h.Conn == nil {
		return h.ServerName
	}
	address, _, _ := net.SplitHostPort(h.Conn.LocalAddr().String())
	return address
}

// Listen implements system.Listener.
func (l *Listeners) Listen(addrs []string) error {
	return l.sockets.Set(addrs, func(ln net.Listener) {
		address := ln.Addr().String()
		ln = clients{ln, &l.pool}
		if c := l.tls(); c != nil {
			ln = tls.NewListener(ln, c)
		}
		if err := l.Server.Serve(ln); err != nil && !errors.Is(err, net.ErrClosed) {
			l.Log.Error("listener failed", "address", address, "error", err)
		}
	})
}

// Sockets is a set of listening TCP sockets that can change.
type Sockets struct {
	mu   sync.Mutex
	open map[string]net.Listener
}

// ListenOn opens a port for the router itself, where its other services are.
func ListenOn(ctx context.Context, port string) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error { return outbound.Bind(c, outbound.Device()) }}
	return lc.Listen(ctx, "tcp", net.JoinHostPort("", port))
}

// Set replaces the set of addresses. serve runs for each new socket until it
// is closed.
func (l *Sockets) Set(addrs []string, serve func(net.Listener)) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	// A socket belongs to an address and a device.
	device := outbound.Device()
	want := map[string]bool{}
	for _, a := range addrs {
		want[a+"%"+device] = true
	}
	// Close first: a specific address clashes with the wildcard.
	for a, ln := range l.open {
		if !want[a] {
			_ = ln.Close()
			delete(l.open, a)
		}
	}
	var errs []error
	for _, a := range addrs {
		if l.open[a+"%"+device] != nil {
			continue
		}
		// The address may not be up yet, or never on this machine.
		lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
			return errors.Join(freebind(network, address, c), outbound.Bind(c, device))
		}}
		ln, err := lc.Listen(context.Background(), "tcp", a)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if l.open == nil {
			l.open = map[string]net.Listener{}
		}
		l.open[a+"%"+device] = ln
		// essential: nobody can log in without it
		go serve(ln)
	}
	return errors.Join(errs...)
}

func freebind(_, _ string, c syscall.RawConn) error {
	var err error
	ctl := c.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_FREEBIND, 1)
	})
	return errors.Join(ctl, err)
}

// Certificate loads the TLS key pair from a file, creating it if necessary.
func Certificate(file string) (cert tls.Certificate, fingerprint string, err error) {
	raw, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		if raw, err = newCertificate(); err == nil {
			err = engine.WriteFileAtomic(file, raw, 0o600)
		}
	}
	if err != nil {
		return cert, "", err
	}
	if cert, err = tls.X509KeyPair(raw, raw); err != nil {
		return cert, "", fmt.Errorf("%s: %w", file, err)
	}
	sum := sha256.Sum256(cert.Certificate[0])
	return cert, hex.EncodeToString(sum[:]), nil
}

func newCertificate() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	// Clients pin the fingerprint, so there is no use in an expiry date. The
	// clock of a new VM may also be off.
	t := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "axion"}, DNSNames: []string{"axion"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return nil, err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})...), nil
}
