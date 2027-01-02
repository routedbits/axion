package certs

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/testutil"
)

func TestLoadedCertificate(t *testing.T) {
	leaf, intermediate, root, key := testutil.Certificate(t, time.Now().Add(time.Hour), "r1.example.net", "192.0.2.1", "2001:db8::1")
	other, _, _, otherKey := testutil.Certificate(t, time.Now().Add(time.Hour), "other.example.net")

	// As authorities deliver it: any order, comments, Windows line ends.
	chain, k, err := Split("subject=x\n" + root + strings.ReplaceAll(key, "\n", "\r\n") + other + intermediate + leaf)
	if err != nil {
		t.Fatal(err)
	}
	if chain != leaf+intermediate+root {
		t.Errorf("chain:\n%s", chain)
	}
	if again, err := ParseChain(chain); err != nil || again != chain {
		t.Errorf("not stable: %v", err)
	}
	if again, err := ParseKey(k); err != nil || again != k || !strings.Contains(k, "BEGIN PRIVATE KEY") {
		t.Errorf("not stable: %v", err)
	}

	m := newManager(t.TempDir(), 0, nil)
	m.Configure([]Request{{Name: "own", Chain: chain, Key: k}})
	for _, name := range []string{"r1.example.net", "192.0.2.1", "2001:db8::1"} {
		if c := m.Get("own", name); c == nil || len(c.Certificate) != 3 {
			t.Errorf("%s: %v", name, c)
		}
	}
	if m.Get("own", "r2.example.net") != nil || m.Get("own", "") != nil {
		t.Error("wrong name accepted")
	}
	s := m.Status()[0]
	if !s.Valid || s.Source != SourceLoaded || strings.Join(s.Domains, " ") != "r1.example.net 192.0.2.1 2001:db8::1" || s.Issuer != "CN=Test Issuing CA" || !s.NextAttempt.IsZero() {
		t.Errorf("status %+v", s)
	}
	if err := m.Renew("own"); !errors.Is(err, ErrNotIssued) {
		t.Errorf("err = %v", err)
	}

	// An expired one is shown but not used, and does not stop the rest.
	expired, _, _, expiredKey := testutil.Certificate(t, time.Now().Add(-time.Hour), "r1.example.net")
	m.Configure([]Request{{Name: "own", Chain: expired, Key: expiredKey}})
	if s := m.Status()[0]; s.Valid || s.Error != "" || s.NotAfter.IsZero() || m.Get("own", "r1.example.net") != nil {
		t.Errorf("status %+v", s)
	}

	if _, err := m.ForClient("own"); err == nil || !strings.Contains(err.Error(), "expired on 2") {
		t.Errorf("the router shows an expired certificate: %v", err)
	}
	if _, err := m.ForClient("other"); !errors.Is(err, ErrUnknown) {
		t.Errorf("err = %v", err)
	}

	// Without names, it is of use for clients only.
	nameless, _, _, namelessKey := testutil.Certificate(t, time.Now().Add(time.Hour))
	m.Configure([]Request{{Name: "own", Chain: nameless, Key: namelessKey}, {Name: "new", Domains: []string{"r1.example.net"}}})
	if c, err := m.ForClient("own"); err != nil || ForServer(c) == nil || m.Get("own", "r1.example.net") != nil {
		t.Errorf("for a client: %v, %v", c, err)
	}
	if _, err := m.ForClient("new"); err == nil || !strings.Contains(err.Error(), "not been obtained") {
		t.Errorf("err = %v", err)
	}
	for want, x := range map[string][2]string{
		"does not belong":          {leaf, otherKey},
		"both chain and":           {leaf, ""},
		"certificate 1: ":          {"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", key},
		"damaged or of an unknown": {leaf, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"},
		"has a passphrase":         {leaf, "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"},
		"more than one":            {leaf, key + otherKey},
	} {
		if _, err := Pair(x[0], x[1]); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	if _, _, err := Split(leaf + otherKey); err == nil || !strings.Contains(err.Error(), "any of the certificates") {
		t.Errorf("err = %v", err)
	}
	if _, _, err := Split(leaf); err == nil {
		t.Error("no key")
	}
	if _, err := ParseChain("nonsense"); err == nil {
		t.Error("nonsense accepted")
	}
	if _, err := ParseKey(leaf); err == nil {
		t.Error("a certificate is not a key")
	}
	// The old format of RSA keys.
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseKey(string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(r)}))); err != nil {
		t.Error(err)
	}
}
