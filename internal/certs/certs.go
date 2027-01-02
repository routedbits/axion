// Package certs obtains certificates from an ACME server such as Let's Encrypt
// and keeps them valid.
package certs

import (
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/net/netutil"

	"github.com/routedbits/axion/internal/dnsprovider"
	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/supervise"
)

// LetsEncrypt is the default server.
const LetsEncrypt = acme.LetsEncryptURL

const (
	attemptTime = 5 * time.Minute
	firstRetry  = 15 * time.Minute // Let's Encrypt allows five failures per hour
	lastRetry   = 24 * time.Hour
	checkEvery  = time.Hour
)

// ErrUnknown is returned for certificates that are not configured.
var ErrUnknown = errors.New("there is no such certificate")

// ErrNotIssued is returned for the renewal of certificates that the user has
// provided.
var ErrNotIssued = errors.New("this certificate was loaded, not obtained from an ACME server; load a new one")

// Request is a certificate that should exist: either one that the user has
// provided, with Chain and Key, or one to obtain.
type Request struct {
	Name       string
	Chain, Key string // PEM

	Domains   []string
	Email     string // optional
	Directory string // of the ACME server
	DNS       DNS
}

// Where certificates come from.
const (
	SourceACME   = "acme"
	SourceLoaded = "loaded"
)

// Status describes a certificate.
type Status struct {
	Name        string    `json:"name"`
	Source      string    `json:"source"` // SourceACME or SourceLoaded
	Domains     []string  `json:"domains"`
	Valid       bool      `json:"valid"`
	Issuer      string    `json:"issuer,omitempty"`
	NotAfter    time.Time `json:"not_after,omitzero"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	Error       string    `json:"error,omitempty"` // of the last attempt
	NextAttempt time.Time `json:"next_attempt,omitzero"`
}

// Manager keeps certificates in a directory.
type Manager struct {
	Dir  string
	Log  *slog.Logger
	HTTP *http.Client
	// Listen opens the port where the server checks that the domains belong to
	// this router. It is only open during a check.
	Listen func(context.Context) (net.Listener, error)
	// Records opens a DNS provider.
	Records func(dnsprovider.Access) dnsprovider.Records
	// DialDNS connects to a name server.
	DialDNS func(ctx context.Context, network, server string) (net.Conn, error)

	mu      sync.Mutex
	entries map[string]*entry
	wake    chan struct{}
}

type entry struct {
	Request
	cert  *tls.Certificate // with Leaf
	err   error
	pause time.Duration
	next  time.Time // no attempt before
}

// stored is the file of a certificate.
type stored struct {
	Directory string   `json:"directory"`
	Domains   []string `json:"domains"`
	Key       []byte   `json:"key"`
	Chain     [][]byte `json:"chain"`
}

func (m *Manager) signal() chan struct{} {
	if m.wake == nil {
		m.wake = make(chan struct{}, 1)
	}
	return m.wake
}

// Configure replaces the list of wanted certificates.
func (m *Manager) Configure(l []Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old := m.entries
	m.entries = map[string]*entry{}
	for _, r := range l {
		if o := old[r.Name]; o != nil && o.Directory == r.Directory && o.Email == r.Email && o.DNS == r.DNS && o.Chain == r.Chain && o.Key == r.Key && slices.Equal(o.Domains, r.Domains) {
			m.entries[r.Name] = o
			continue
		}
		e := &entry{Request: r}
		if r.Chain != "" {
			// The configuration was validated, so this does not fail.
			e.cert, e.err = Pair(r.Chain, r.Key)
			m.entries[r.Name] = e
			continue
		}
		if cert, err := m.load(r); err == nil {
			e.cert = cert
		} else if !errors.Is(err, fs.ErrNotExist) {
			m.Log.Warn("cannot use the saved certificate", "certificate", r.Name, "error", err)
		}
		m.entries[r.Name] = e
	}
	m.poke()
}

func (m *Manager) poke() {
	select {
	case m.signal() <- struct{}{}:
	default:
	}
}

// Renew obtains a certificate again without waiting for its time.
func (m *Manager) Renew(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[name]
	if e == nil {
		return fmt.Errorf("%w: %s", ErrUnknown, name)
	}
	if e.Chain != "" {
		return ErrNotIssued
	}
	e.next, e.pause = time.Time{}, -1
	m.poke()
	return nil
}

// Get returns a valid certificate for a server name, or nil.
func (m *Manager) Get(name, server string) *tls.Certificate {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[name]
	if e == nil || e.cert == nil || time.Now().After(e.cert.Leaf.NotAfter) || e.cert.Leaf.VerifyHostname(server) != nil {
		return nil
	}
	return e.cert
}

// ForClient returns a valid certificate by which the router tells a server who it is.
func (m *Manager) ForClient(name string) (*tls.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch e := m.entries[name]; {
	case e == nil:
		return nil, ErrUnknown
	case e.cert == nil:
		return nil, errors.New("it has not been obtained yet")
	case time.Now().After(e.cert.Leaf.NotAfter):
		return nil, fmt.Errorf("it has expired on %s", e.cert.Leaf.NotAfter.Format(time.DateOnly))
	default:
		return e.cert, nil
	}
}

// Status lists the certificates.
func (m *Manager) Status() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Status{}
	for _, e := range m.entries {
		s := Status{Name: e.Name, Source: SourceACME, Domains: e.Domains}
		if e.Chain != "" {
			s.Source = SourceLoaded
			if e.cert != nil {
				s.Domains = slices.Clone(e.cert.Leaf.DNSNames)
				for _, ip := range e.cert.Leaf.IPAddresses {
					s.Domains = append(s.Domains, ip.String())
				}
			}
		} else {
			s.NextAttempt = e.due()
		}
		if e.err != nil {
			s.Error = e.err.Error()
		}
		if e.cert != nil {
			sum := sha256.Sum256(e.cert.Certificate[0])
			s.Issuer = cmp.Or(e.cert.Leaf.Issuer.String(), "unknown")
			s.NotAfter, s.Fingerprint = e.cert.Leaf.NotAfter, hex.EncodeToString(sum[:])
			s.Valid = time.Now().Before(s.NotAfter)
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b Status) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// due tells when to obtain the certificate. A third of the lifetime is left for
// problems, whatever the lifetime is.
func (e *entry) due() time.Time {
	if e.cert == nil || e.pause < 0 {
		return e.next
	}
	l := e.cert.Leaf
	renew := l.NotAfter.Add(-l.NotAfter.Sub(l.NotBefore) / 3)
	if renew.Before(e.next) {
		return e.next
	}
	return renew
}

// Run obtains and renews certificates until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	m.mu.Lock()
	wake := m.signal()
	m.mu.Unlock()
	for {
		wait := checkEvery
		m.mu.Lock()
		entries := make([]*entry, 0, len(m.entries))
		for _, e := range m.entries {
			entries = append(entries, e)
		}
		m.mu.Unlock()
		for _, e := range entries {
			if e.Chain != "" {
				continue
			}
			m.mu.Lock()
			due := time.Until(e.due())
			m.mu.Unlock()
			if due <= 0 {
				done := supervise.Busy(ctx)
				m.attempt(ctx, e)
				done()
				continue
			}
			wait = min(wait, due)
		}
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-time.After(wait):
		}
	}
}

func (m *Manager) attempt(ctx context.Context, e *entry) {
	part := ctx
	ctx, cancel := context.WithTimeout(ctx, attemptTime)
	defer cancel()
	cert, err := m.obtain(ctx, e.Request)
	if err != nil && part.Err() != nil {
		return // interrupted, which is no failure
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil && len(err.Error()) > maxError {
		err = errors.New(strings.ToValidUTF8(err.Error()[:maxError], "") + "...")
	}
	if e.err = err; err != nil {
		e.pause = min(max(firstRetry, e.pause*2), lastRetry)
		e.next = time.Now().Add(e.pause)
		m.Log.Error("cannot obtain a certificate", "certificate", e.Name, "error", err, "next", e.next.Format(time.RFC3339))
		return
	}
	e.cert, e.pause, e.next = cert, 0, time.Time{}
	m.Log.Info("new certificate", "certificate", e.Name, "domains", e.Domains, "until", cert.Leaf.NotAfter.Format(time.RFC3339))
}

const (
	maxError    = 1 << 10
	maxACME     = 8 << 20
	maxCheckers = 256
)

// limited returns a client that reads no more than a server has reason to send.
// The ACME library reads everything.
func limited(c *http.Client) *http.Client {
	l := *c
	l.Transport = limitedTransport{cmp.Or(c.Transport, outbound.Management)}
	return &l
}

type limitedTransport struct{ http.RoundTripper }

func (t limitedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Accept-Encoding", "identity") // a small answer must not become a large one
	resp, err := t.RoundTripper.RoundTrip(r)
	if err == nil {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.LimitReader(resp.Body, maxACME), resp.Body}
	}
	return resp, err
}

func (m *Manager) obtain(ctx context.Context, r Request) (*tls.Certificate, error) {
	account, err := m.accountKey(r.Directory)
	if err != nil {
		return nil, err
	}
	c := &acme.Client{Key: account, DirectoryURL: r.Directory, HTTPClient: limited(m.HTTP), UserAgent: "axion"}
	contact := &acme.Account{}
	if r.Email != "" {
		contact.Contact = []string{"mailto:" + r.Email}
	}
	// Whoever configures it has accepted the terms of the server.
	if _, err := c.Register(ctx, contact, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, fmt.Errorf("register: %w", err)
	}
	order, err := c.AuthorizeOrder(ctx, acme.DomainIDs(r.Domains...))
	if err != nil {
		return nil, fmt.Errorf("order: %w", err)
	}
	if err := m.authorize(ctx, c, r.Domains, r.DNS, order.AuthzURLs); err != nil {
		return nil, err
	}
	if order, err = c.WaitOrder(ctx, order.URI); err != nil {
		return nil, fmt.Errorf("order: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{}, DNSNames: r.Domains}, key)
	if err != nil {
		return nil, err
	}
	chain, _, err := c.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, fmt.Errorf("issue: %w", err)
	}
	return m.save(r, key, chain)
}

// authorize proves that the domains belong to the user.
func (m *Manager) authorize(ctx context.Context, c *acme.Client, domains []string, dns DNS, urls []string) error {
	kind, over := "http-01", "HTTP"
	if dns.used() {
		kind, over = "dns-01", "DNS"
	}
	answers := map[string]string{}
	var records []txtRecord
	var open []*acme.Challenge
	var pending []string
	for _, u := range urls {
		a, err := c.GetAuthorization(ctx, u)
		if err != nil {
			return fmt.Errorf("authorization: %w", err)
		}
		if a.Status == acme.StatusValid {
			continue
		}
		if !slices.ContainsFunc(domains, func(d string) bool { return strings.EqualFold(strings.TrimPrefix(d, "*."), a.Identifier.Value) }) {
			return fmt.Errorf("the server wants a check for %.253q, which nobody asked for", a.Identifier.Value)
		}
		i := slices.IndexFunc(a.Challenges, func(x *acme.Challenge) bool { return x.Type == kind })
		if i < 0 {
			return fmt.Errorf("the server offers no check over %s for %s", over, a.Identifier.Value)
		}
		x := a.Challenges[i]
		if dns.used() {
			value, err := c.DNS01ChallengeRecord(x.Token)
			if err != nil {
				return err
			}
			records = append(records, txtRecord{name: dns.record(a.Identifier.Value), value: value})
		} else {
			answer, err := c.HTTP01ChallengeResponse(x.Token)
			if err != nil {
				return err
			}
			answers[c.HTTP01ChallengePath(x.Token)] = answer
		}
		open, pending = append(open, x), append(pending, u)
	}
	if len(open) == 0 {
		return nil
	}
	if dns.used() {
		remove, err := m.publish(ctx, dns.Access, records)
		defer remove()
		if err != nil {
			return err
		}
	} else {
		stop, err := m.serve(ctx, answers)
		if err != nil {
			return err
		}
		defer stop()
	}
	for i, x := range open {
		if _, err := c.Accept(ctx, x); err != nil {
			return fmt.Errorf("check: %w", err)
		}
		if _, err := c.WaitAuthorization(ctx, pending[i]); err != nil {
			return explain(err)
		}
	}
	return nil
}

// serve opens the port for the check until stop is called.
func (m *Manager) serve(ctx context.Context, answers map[string]string) (stop func(), err error) {
	l, err := m.Listen(ctx)
	if err != nil {
		return nil, fmt.Errorf("open the port for the check: %w", err)
	}
	srv := &http.Server{ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 8 << 10,
		ErrorLog: slog.NewLogLogger(m.Log.Handler(), slog.LevelDebug),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			answer, ok := answers[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(answer))
		})}
	srv.SetKeepAlivesEnabled(false) // anybody can connect
	supervise.Go("certificates", func() { _ = srv.Serve(netutil.LimitListener(l, maxCheckers)) })
	return func() { _ = srv.Close() }, nil
}

// explain prefers what the server says about a failed check.
func explain(err error) error {
	var failed *acme.AuthorizationError
	if errors.As(err, &failed) && len(failed.Errors) > 0 {
		var details []error
		for _, e := range failed.Errors {
			var x *acme.Error
			if errors.As(e, &x) {
				e = errors.New(x.Detail)
			}
			details = append(details, e)
		}
		return fmt.Errorf("the server could not check %s: %w", failed.Identifier, errors.Join(details...))
	}
	return fmt.Errorf("check: %w", err)
}

func (m *Manager) accountKey(directory string) (crypto.Signer, error) {
	sum := sha256.Sum256([]byte(directory))
	file := filepath.Join(m.Dir, "account-"+hex.EncodeToString(sum[:8])+".pem")
	b, err := os.ReadFile(file)
	if err == nil {
		p, _ := pem.Decode(b)
		if p == nil {
			return nil, fmt.Errorf("%s is damaged", file)
		}
		return x509.ParseECPrivateKey(p.Bytes)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return nil, err
	}
	return key, engine.WriteFileAtomic(file, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
}

func (m *Manager) file(name string) string { return filepath.Join(m.Dir, "cert-"+name+".json") }

func (m *Manager) save(r Request, key *ecdsa.PrivateKey, chain [][]byte) (*tls.Certificate, error) {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	s := stored{r.Directory, r.Domains, der, chain}
	cert, err := s.certificate()
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	return cert, engine.WriteFileAtomic(m.file(r.Name), b, 0o600)
}

func (s stored) certificate() (*tls.Certificate, error) {
	key, err := x509.ParseECPrivateKey(s.Key)
	if err != nil {
		return nil, err
	}
	if len(s.Chain) == 0 {
		return nil, errors.New("no certificate")
	}
	leaf, err := x509.ParseCertificate(s.Chain[0])
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: s.Chain, PrivateKey: key, Leaf: leaf}, nil
}

// load returns the saved certificate if it is the wanted one.
func (m *Manager) load(r Request) (*tls.Certificate, error) {
	b, err := os.ReadFile(m.file(r.Name))
	if err != nil {
		return nil, err
	}
	var s stored
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	if s.Directory != r.Directory || !slices.Equal(s.Domains, r.Domains) {
		return nil, fs.ErrNotExist
	}
	return s.certificate()
}
