package outbound

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/testutil"
)

// public is a server with a certificate of an authority that all the world trusts.
var public tls.Certificate

// early stands in for a test before the first one.
type early struct{ testing.TB }

func (early) Helper()           {}
func (early) Fatal(args ...any) { panic(fmt.Sprint(args...)) }

// TestMain replaces the public authorities of this machine, which are read only once.
func TestMain(m *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "")
		if err != nil {
			panic(err)
		}
		defer func() { _ = os.RemoveAll(dir) }()
		var root string
		public, root = issued(early{}, time.Now().Add(time.Hour), "127.0.0.1")
		if err := os.WriteFile(filepath.Join(dir, "roots.pem"), []byte(root), 0o600); err != nil {
			panic(err)
		}
		_ = os.Setenv("SSL_CERT_FILE", filepath.Join(dir, "roots.pem"))
		_ = os.Setenv("SSL_CERT_DIR", dir)
		return m.Run()
	}())
}

// issued returns a certificate for a server and the authority that it is from.
func issued(t testing.TB, until time.Time, names ...string) (c tls.Certificate, root string) {
	leaf, intermediate, root, key := testutil.Certificate(t, until, names...)
	c, err := tls.X509KeyPair([]byte(leaf+intermediate), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return c, root
}

func serve(t *testing.T, c tls.Certificate) string {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hi") }))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{c}}
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.URL
}

func TestTrust(t *testing.T) {
	Install()
	defer SetAuthorities(nil)
	soon := time.Now().Add(time.Hour)
	inside, internal := issued(t, soon, "127.0.0.1")
	laboratory, lab := issued(t, soon, "127.0.0.1")
	elsewhere, other := issued(t, soon, "192.0.2.1")
	old, expired := issued(t, time.Now().Add(-time.Hour), "127.0.0.1")
	servers := map[string]string{"public": serve(t, public), "internal": serve(t, inside), "lab": serve(t, laboratory), "wrong name": serve(t, elsewhere), "expired": serve(t, old)}

	get := func(t *testing.T, rt http.RoundTripper, url string) error {
		t.Helper()
		resp, err := (&http.Client{Transport: rt}).Get(url)
		if err == nil {
			if resp.ProtoMajor != 2 {
				t.Errorf("%s: %s instead of HTTP/2", url, resp.Proto)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		return err
	}
	// All ways to connect must come to the same conclusion.
	want := func(t *testing.T, o TLS, server, problem string) {
		t.Helper()
		ways := map[string]func(url string) error{
			"HTTP": func(url string) error { return get(t, Transport("", o), url) },
			"TLS": func(url string) error {
				c, _, err := DialTLS(t.Context(), "", strings.TrimPrefix(url, "https://"), o)
				if err == nil {
					_ = c.Close()
				}
				return err
			},
		}
		if o == (TLS{}) {
			ways["management"] = func(url string) error { return get(t, http.DefaultClient.Transport, url) }
			ways["download"] = func(url string) error {
				_, err := readFile(t.Context(), url, "", 1000, (&net.Dialer{}).DialContext)
				return err
			}
		}
		for way, connect := range ways {
			if err := connect(servers[server]); problem == "" && err != nil || problem != "" && (err == nil || !strings.Contains(err.Error(), problem)) {
				t.Errorf("%s to %s: %v, want %q", way, server, err, problem)
			}
		}
	}

	const unknown = "unknown authority"
	want(t, TLS{}, "public", "")
	want(t, TLS{}, "internal", unknown)
	want(t, TLS{Authority: "internal"}, "public", "there is no system certificate-authority internal") // and not the public ones instead

	configured := []Authority{{Name: "internal", PEM: internal}, {Name: "lab", PEM: lab, OnlyNamed: true}, {Name: "other", PEM: other}, {Name: "expired", PEM: expired}}
	SetAuthorities(configured)
	want(t, TLS{}, "public", "")
	want(t, TLS{}, "internal", "")
	want(t, TLS{}, "lab", unknown)
	want(t, TLS{}, "wrong name", "valid for 192.0.2.1, not 127.0.0.1")
	want(t, TLS{}, "expired", "expired")
	want(t, TLS{Authority: "internal"}, "internal", "")
	want(t, TLS{Authority: "lab"}, "lab", "")
	for _, server := range []string{"public", "internal"} {
		want(t, TLS{Authority: "lab"}, server, unknown)
		want(t, TLS{Authority: "lab"}, server, "only system certificate-authority lab is trusted here")
	}
	if l := Authorities(); len(l) != 4 || l[0].Name != "expired" || l[0].Valid || !l[1].Valid || l[1].Subject != "CN=Test Root" || !l[2].OnlyNamed {
		t.Errorf("%+v", l)
	}

	// A connection that waits for reuse is from before, when its server was trusted.
	conn, current, err := DialTLS(context.Background(), "", strings.TrimPrefix(servers["internal"], "https://"), TLS{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	SetAuthorities(slices.Clone(configured))
	if !current() {
		t.Error("the same authorities again are no change")
	}
	SetAuthorities(nil)
	if current() {
		t.Error("nobody notices that the authority is gone")
	}
	want(t, TLS{}, "internal", unknown)
	want(t, TLS{}, "public", "")
	if trusted != nil || len(Authorities()) != 0 {
		t.Error("something of the authorities is left")
	}
}

// TestConstrainedAuthority: an authority that may only sign for some addresses cannot be
// used for others, which its intermediate would allow if it were trusted itself.
func TestConstrainedAuthority(t *testing.T) {
	defer SetAuthorities(nil)
	sign := func(name string, serial int64, by *x509.Certificate, key *ecdsa.PrivateKey, change func(*x509.Certificate)) (*x509.Certificate, *ecdsa.PrivateKey) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true}
		change(c)
		if by == nil {
			by, key = c, k
		}
		der, err := x509.CreateCertificate(rand.Reader, c, by, k.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		if c, err = x509.ParseCertificate(der); err != nil {
			t.Fatal(err)
		}
		return c, k
	}
	root, rootKey := sign("root", 1, nil, nil, func(c *x509.Certificate) {
		c.IsCA, c.KeyUsage = true, x509.KeyUsageCertSign
		c.PermittedDNSDomainsCritical, c.PermittedIPRanges = true, []*net.IPNet{{IP: net.IPv4(192, 0, 2, 0).To4(), Mask: net.CIDRMask(24, 32)}}
	})
	sub, subKey := sign("intermediate", 2, root, rootKey, func(c *x509.Certificate) { c.IsCA, c.KeyUsage = true, x509.KeyUsageCertSign })
	end, key := sign("server", 3, sub, subKey, func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)} })
	url := serve(t, tls.Certificate{Certificate: [][]byte{end.Raw, sub.Raw}, PrivateKey: key})
	SetAuthorities([]Authority{{Name: "limited", PEM: testutil.PEM(root)}})
	if _, err := (&http.Client{Transport: Management}).Get(url); err == nil || !strings.Contains(err.Error(), "not permitted by any constraint") {
		t.Errorf("the constraint is ignored: %v", err)
	}
	if _, err := CheckAuthority(testutil.PEM(root) + testutil.PEM(sub)); err == nil {
		t.Error("the intermediate would be trusted without the constraint")
	}
	// The same with the name of the root in another encoding.
	other := *root
	other.RawSubject = bytes.Replace(root.RawSubject, []byte{19, 4, 'r', 'o', 'o', 't'}, []byte{12, 4, 'r', 'o', 'o', 't'}, 1)
	sub, _ = sign("intermediate", 4, &other, rootKey, func(c *x509.Certificate) { c.IsCA, c.KeyUsage = true, x509.KeyUsageCertSign })
	if _, err := CheckAuthority(testutil.PEM(root) + testutil.PEM(sub)); err == nil || bytes.Equal(sub.RawIssuer, root.RawSubject) {
		t.Errorf("another encoding of the name hides the issuer: %v", err)
	}
}

// Go cannot check signatures of this kind of key, Ed448.
const uncheckedRoot = `-----BEGIN CERTIFICATE-----
MIIBnjCCAR6gAwIBAgIUS529pqrzdpRwZPlgFJDfbRWC+MMwBQYDK2VxMBgxFjAU
BgNVBAMMDUxpbWl0ZWQgZWQ0NDgwHhcNMjcwMTAyMDMxNDQyWhcNMzYxMjMwMDMx
NDQyWjAYMRYwFAYDVQQDDA1MaW1pdGVkIGVkNDQ4MEMwBQYDK2VxAzoAPMGG/Blm
HUReogAfS6n0U67LnvZr+f1MA+hEgJ1vyfyWonBhXO60LNks9bysMS3NOViAp1AG
oM8Ao2EwXzAdBgNVHQ4EFgQUrU2EiVEzwggeLOZ6MrGys76cC60wDwYDVR0TAQH/
BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAgQwHQYDVR0eAQH/BBMwEaAPMA2CC2V4YW1w
bGUubmV0MAUGAytlcQNzABBl//D3E1yHGBLOdS3cP8uLD52/6yGsmRH56dS35Qpx
OmEjJvdLj/sfXtn6ivgbm/ldJ4ymv8nWAJF9TfdEg6bR5+Pb8wtgHmyiaHD7lRrF
4giVtROPxvgHF2/gGZiH4PO1SkiHC4XEExFUi4tvMe8eAA==
-----END CERTIFICATE-----
`

const uncheckedIntermediate = `-----BEGIN CERTIFICATE-----
MIIBcTCB8qADAgECAhRrPSNqAFAVaC5K+RoindHRwM4x0zAFBgMrZXEwGDEWMBQG
A1UEAwwNTGltaXRlZCBlZDQ0ODAeFw0yNzAxMDIwMzE0NDJaFw0zNjEyMzAwMzE0
NDJaMBQxEjAQBgNVBAMMCVN1YiBlZDQ0ODBZMBMGByqGSM49AgEGCCqGSM49AwEH
A0IABFnnoFcTjDInlJKOGJ3AH5rtkIiKRXVEMDu3AnILcRBShpfjZxM4B+ebYGFr
hOPFaOi+yQxi/RuQu5BXmQ1Td6WjIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0P
AQH/BAQDAgIEMAUGAytlcQNzAB8crHkcH6nCtPkGaCpHpvkM3EPxrIRZkB9mX+OJ
LG6jB9qKTF09g6ja7h3zsKeArS0tdU1fksXqAPZm/L99i/iUr9XIMTEryWYMidBA
EW1s9sLRwp17LQlhZApTayHQw91duKHgDxuuqIYWqDjhqkMJAA==
-----END CERTIFICATE-----
`

func TestUncheckedIssuer(t *testing.T) {
	if _, err := CheckAuthority(uncheckedRoot + uncheckedIntermediate); err == nil || !strings.Contains(err.Error(), "certificate 2 (CN=Sub ed448) was issued by certificate 1 (CN=Limited ed448)") {
		t.Errorf("err = %v", err)
	}
	if _, err := CheckAuthority(uncheckedRoot); err != nil {
		t.Error(err)
	}
}

// TestDeviceChange: what waits for reuse is bound to the device from before.
func TestDeviceChange(t *testing.T) {
	gone := make(chan struct{}, 1)
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			gone <- struct{}{}
		}
	}
	s.Start()
	defer s.Close()
	resp, err := (&http.Client{Transport: Management}).Get(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	SetDevice("vrf-other")
	defer SetDevice("")
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
		t.Error("the connection is still open")
	}
}

func TestParseAuthority(t *testing.T) {
	leaf, intermediate, root, key := testutil.Certificate(t, time.Now().Add(time.Hour), "r1.example.net")
	_, _, next, _ := testutil.Certificate(t, time.Now().Add(time.Hour)) // has the same name, as after a renewal
	got, err := CheckAuthority("Subject: words that openssl adds\n" + root + "\n\n" + next)
	if err != nil || got != root+next {
		t.Errorf("%q, %v", got, err)
	}
	if _, err := CheckAuthority(intermediate); err != nil {
		t.Errorf("an intermediate alone may be all that is trusted: %v", err)
	}
	for text, want := range map[string]string{
		next + intermediate + root: "certificate 2 (CN=Test Issuing CA) was issued by certificate 3 (CN=Test Root)",
		"":                         "no certificate in PEM format",
		"nonsense":                 "no certificate in PEM format",
		root + leaf:                "certificate 2 (CN=router) is not that of a certificate authority",
		root + key:                 "private key",
		"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n": "certificate 1: ",
	} {
		if got, err := CheckAuthority(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.40q: %q, %v, want %q", text, got, err, want)
		}
	}
}

// TestClientCertificate: the router shows who it is only where that is configured, and with
// the newest certificate.
func TestClientCertificate(t *testing.T) {
	inside, root := issued(t, time.Now().Add(time.Hour), "127.0.0.1")
	mine, mineRoot := issued(t, time.Now().Add(time.Hour), "router1")
	renewed, renewedRoot := issued(t, time.Now().Add(time.Hour), "router1")
	stranger, _ := issued(t, time.Now().Add(time.Hour), "router1")
	SetAuthorities([]Authority{{Name: "internal", PEM: root}})
	defer SetAuthorities(nil)
	current := mine
	var missing error
	SetCertificates(func(name string) (*tls.Certificate, error) {
		if name != "router1" {
			return nil, errors.New("there is no such certificate")
		}
		return &current, missing
	})
	defer SetCertificates(nil)

	clients := x509.NewCertPool()
	clients.AppendCertsFromPEM([]byte(mineRoot + renewedRoot))
	start := func(auth tls.ClientAuthType, version uint16) string {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, c := range r.TLS.PeerCertificates[:min(1, len(r.TLS.PeerCertificates))] {
				_, _ = io.WriteString(w, Fingerprint(c))
			}
		}))
		s.Config.ErrorLog = log.New(io.Discard, "", 0)
		s.TLS = &tls.Config{Certificates: []tls.Certificate{inside}, ClientCAs: clients, ClientAuth: auth, MaxVersion: version}
		s.StartTLS()
		t.Cleanup(s.Close)
		return s.URL
	}
	shown := func(url string, o TLS) (string, error) {
		resp, err := (&http.Client{Transport: Transport("", o)}).Get(url)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	named := TLS{Certificate: "router1"}
	curious := start(tls.RequestClientCert, 0)
	if got, err := shown(curious, TLS{}); got != "" || err != nil {
		t.Errorf("the router tells a server that only asks who it is: %q, %v", got, err)
	}
	if _, err := shown(curious, TLS{Certificate: "typo"}); err == nil || !strings.Contains(err.Error(), "system certificate typo: there is no such certificate") {
		t.Errorf("err = %v", err)
	}
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		strict := start(tls.RequireAndVerifyClientCert, version)
		if _, err := shown(strict, TLS{}); err == nil {
			t.Error("the server lets everybody in")
		}
		current = mine
		if version == tls.VersionTLS13 { // which has to wait for the verdict
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			start := time.Now()
			_, _, err := DialTLS(ctx, "", strings.TrimPrefix(strict, "https://"), named)
			cancel()
			if took := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || took > verdict/2 {
				t.Errorf("cancelled: %v after %s", err, took)
			}
		}
		if got, err := shown(strict, named); got != Fingerprint(mine.Leaf) || err != nil {
			t.Errorf("shown: %q, %v", got, err)
		}
		conn, same, err := DialTLS(t.Context(), "", strings.TrimPrefix(strict, "https://"), named)
		if err != nil {
			t.Fatal(err)
		}
		if !same() {
			t.Error("the certificate is still the same")
		}
		current = renewed
		if same() {
			t.Error("nobody notices the renewed certificate")
		}
		_ = conn.Close()
		if got, err := shown(strict, named); got != Fingerprint(renewed.Leaf) || err != nil {
			t.Errorf("after the renewal: %q, %v", got, err)
		}
		current = stranger
		_, err = shown(strict, named)
		_, _, err2 := DialTLS(t.Context(), "", strings.TrimPrefix(strict, "https://"), named)
		for _, err := range []error{err, err2} {
			if err == nil || !strings.Contains(err.Error(), "the server was shown system certificate router1") {
				t.Errorf("TLS %x: %v", version, err)
			}
		}
	}
	missing = errors.New("it has expired on 2027-01-01")
	if _, err := shown(curious, named); err == nil || !strings.Contains(err.Error(), "system certificate router1: it has expired") {
		t.Errorf("err = %v", err)
	}
}
