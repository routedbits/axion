package outbound

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// This file decides whom the router believes when it connects with TLS. All connections
// of the router get their settings here; a test finds those that do not.

// Authority is a private certificate authority.
type Authority struct {
	Name string
	PEM  string // one or more certificates, see ParseAuthority
	// OnlyNamed authorities are not trusted by connections that do not name them.
	OnlyNamed bool
}

// AuthorityStatus describes a certificate of an authority.
type AuthorityStatus struct {
	Name        string    `json:"name"`
	Subject     string    `json:"subject"`
	Valid       bool      `json:"valid"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Fingerprint string    `json:"fingerprint"` // SHA-256
	OnlyNamed   bool      `json:"only_where_named"`
}

// TLS says what is special about a connection. The zero value is right for most.
type TLS struct {
	// Authority is the name of the only one to trust, "" for the public ones and
	// those of the whole system.
	Authority string
}

// trust is what the configured authorities amount to. It does not change, so that
// comparing pointers tells whether a connection was made with the current one.
type trust struct {
	configured []Authority
	system     *x509.CertPool            // nil for the public ones
	named      map[string]*x509.CertPool // by authority
	certs      map[string][]*x509.Certificate
}

var (
	trustMu sync.Mutex
	trusted *trust // nil without private authorities, which costs nothing
	// transports has an HTTP transport per kind of connection, so that connections are
	// reused.
	transports = map[transport]*http.Transport{}
)

// SetAuthorities replaces the private authorities. New connections use them at once, and
// connections from before are not used again.
func SetAuthorities(l []Authority) {
	trustMu.Lock()
	defer trustMu.Unlock()
	if trusted == nil && len(l) == 0 || trusted != nil && slices.Equal(trusted.configured, l) {
		return
	}
	trusted = newTrust(l)
	for k, h := range transports {
		h.CloseIdleConnections()
		delete(transports, k)
	}
}

func newTrust(l []Authority) *trust {
	if len(l) == 0 {
		return nil
	}
	t := &trust{configured: slices.Clone(l), named: map[string]*x509.CertPool{}, certs: map[string][]*x509.Certificate{}}
	for _, a := range l {
		certs, _ := ParseAuthority(a.PEM) // validated by the schema; without any, nothing is trusted
		t.certs[a.Name], t.named[a.Name] = certs, x509.NewCertPool()
		for _, c := range certs {
			t.named[a.Name].AddCert(c)
		}
		if a.OnlyNamed {
			continue
		}
		if t.system == nil {
			var err error
			if t.system, err = x509.SystemCertPool(); err != nil {
				t.system = x509.NewCertPool() // there are no public ones here
			}
		}
		for _, c := range certs {
			t.system.AddCert(c)
		}
	}
	return t
}

// config returns the settings of a connection. The caller holds trustMu.
func (o TLS) config() (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if o.Authority != "" {
		if trusted != nil {
			c.RootCAs = trusted.named[o.Authority]
		}
		if c.RootCAs == nil { // which would mean the public ones
			return nil, fmt.Errorf("there is no system certificate-authority %s", o.Authority)
		}
	} else if trusted != nil {
		c.RootCAs = trusted.system
	}
	return c, nil
}

// explain completes the error of a connection that would work without the limit to one
// authority. The others tell the reason well enough.
func (o TLS) explain(err error) error {
	var unknown x509.UnknownAuthorityError
	if o.Authority != "" && errors.As(err, &unknown) {
		return fmt.Errorf("%w; only system certificate-authority %s is trusted here", err, o.Authority)
	}
	return err
}

// transport is an HTTP transport that follows changes of the trust.
type transport struct {
	device string
	TLS
}

// Transport returns the HTTP transport that uses a given device, "" for none.
func Transport(device string, o TLS) http.RoundTripper { return transport{device, o} }

// RoundTrip implements http.RoundTripper.
func (t transport) RoundTrip(r *http.Request) (*http.Response, error) {
	h, err := t.current()
	if err != nil {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	resp, err := h.RoundTrip(r)
	return resp, t.explain(err)
}

func (t transport) current() (*http.Transport, error) {
	trustMu.Lock()
	defer trustMu.Unlock()
	if h := transports[t]; h != nil {
		return h, nil // SetAuthorities leaves no old ones
	}
	c, err := t.config()
	if err != nil {
		return nil, err
	}
	h := newTransport(DialerIn(t.device).DialContext, c)
	transports[t] = h
	return h, nil
}

// forget gives up the connections for management that are bound to a device.
func forget(device string) {
	trustMu.Lock()
	defer trustMu.Unlock()
	k := transport{device, TLS{}}
	if h := transports[k]; h != nil {
		h.CloseIdleConnections()
		delete(transports, k)
	}
}

func newTransport(dial func(ctx context.Context, network, address string) (net.Conn, error), c *tls.Config) *http.Transport {
	h := http.DefaultTransport.(*http.Transport).Clone()
	h.DialContext, h.TLSClientConfig = dial, c
	return h
}

// Management is the HTTP transport for what the router does for itself, such as
// certificates and DNS providers. It follows SetDevice.
var Management http.RoundTripper = management{}

type management struct{}

func (management) RoundTrip(r *http.Request) (*http.Response, error) {
	return Transport(Device(), TLS{}).RoundTrip(r)
}

// DialTLS connects to a server that does not speak HTTP. current tells later whether a new
// connection would trust the same.
func DialTLS(ctx context.Context, device, address string, o TLS) (conn net.Conn, current func() bool, err error) {
	trustMu.Lock()
	c, err := o.config()
	made := trusted
	trustMu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	if conn, err = (&tls.Dialer{NetDialer: DialerIn(device), Config: c}).DialContext(ctx, "tcp", address); err != nil {
		return nil, nil, o.explain(err)
	}
	return conn, func() bool {
		trustMu.Lock()
		defer trustMu.Unlock()
		return trusted == made
	}, nil
}

// Authorities lists the certificates of the private authorities.
func Authorities() []AuthorityStatus {
	trustMu.Lock()
	t := trusted
	trustMu.Unlock()
	out := []AuthorityStatus{}
	if t == nil {
		return out
	}
	now := time.Now()
	for _, a := range t.configured {
		for _, c := range t.certs[a.Name] {
			out = append(out, AuthorityStatus{Name: a.Name, Subject: Subject(c), Valid: !now.Before(c.NotBefore) && !now.After(c.NotAfter),
				NotBefore: c.NotBefore, NotAfter: c.NotAfter, Fingerprint: Fingerprint(c), OnlyNamed: a.OnlyNamed})
		}
	}
	slices.SortStableFunc(out, func(a, b AuthorityStatus) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

// Subject names the owner of a certificate.
func Subject(c *x509.Certificate) string { return cmp.Or(c.Subject.String(), "unknown") }

// Fingerprint is the SHA-256 of a certificate.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

const pemCertificate = "CERTIFICATE"

// ParseAuthority reads the certificates of an authority in PEM format. Expired ones pass:
// they must not keep the rest of the configuration from starting, and nothing trusts them.
func ParseAuthority(text string) (out []*x509.Certificate, err error) {
	for rest := []byte(text); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if strings.HasSuffix(b.Type, "PRIVATE KEY") {
			return nil, errors.New("there is a private key in it; that of an authority must not be on a router")
		}
		if b.Type != pemCertificate {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %w", len(out)+1, err)
		}
		if !c.BasicConstraintsValid || !c.IsCA || c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, fmt.Errorf("certificate %d (%s) is not that of a certificate authority", len(out)+1, Subject(c))
		}
		out = append(out, c)
	}
	// Trusted by itself, a certificate has none of the limits of the one above it, such as
	// the names that it may sign for.
	for i, c := range out {
		if j := issuer(out, i); j >= 0 {
			return nil, fmt.Errorf("certificate %d (%s) was issued by certificate %d (%s), which is enough: servers send the others", i+1, Subject(c), j+1, Subject(out[j]))
		}
	}
	if len(out) == 0 {
		return nil, errors.New("there is no certificate in PEM format, which starts with -----BEGIN CERTIFICATE-----")
	}
	return out, nil
}

// issuer finds the certificate that another one in the list is from, or -1. The name alone is
// enough, as there are signatures that cannot be checked here. So is the signature alone, as
// names can be written in several ways.
func issuer(l []*x509.Certificate, of int) int {
	c := l[of]
	if bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil {
		return -1 // self-signed
	}
	named := -1
	for i, by := range l {
		if i == of {
			continue
		}
		if c.CheckSignatureFrom(by) == nil {
			return i
		}
		if bytes.Equal(c.RawIssuer, by.RawSubject) {
			named = i
		}
	}
	return named
}

// CheckAuthority returns the certificates of an authority without anything else that was in
// the text.
func CheckAuthority(text string) (string, error) {
	l, err := ParseAuthority(text)
	var b bytes.Buffer
	for _, c := range l {
		_ = pem.Encode(&b, &pem.Block{Type: pemCertificate, Bytes: c.Raw}) // a buffer takes everything
	}
	return b.String(), err
}
