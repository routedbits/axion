// Package testutil has helpers shared by the tests of features.
package testutil

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/schema"

	"golang.org/x/crypto/ssh"
)

// Config parses text with the schema of a feature.
func Config(t testing.TB, nodes []*schema.Node, text string) *config.Node {
	t.Helper()
	root, err := schema.Merge(nodes)
	if err != nil {
		t.Fatal(err)
	}
	c := config.New(root)
	if err := c.ParseText(text); err != nil {
		t.Fatal(err)
	}
	return c
}

// WantErrors checks that errs has one error per wanted substring, in order.
func WantErrors(t testing.TB, errs []error, want ...string) {
	t.Helper()
	if len(errs) != len(want) {
		t.Errorf("got %d errors, want %d: %v", len(errs), len(want), errors.Join(errs...))
		return
	}
	for i, w := range want {
		if !strings.Contains(errs[i].Error(), w) {
			t.Errorf("error %q does not contain %q", errs[i], w)
		}
	}
}

// network is locked by the tests of this program that use it.
var network struct {
	sync.Mutex
	users int
	file  *os.File
}

// RequireNamespace skips tests that would change the host's network. "make
// test" runs them in a container that has its own. All packages are tested there
// at once, so the tests of others wait until this one ends: the rules of one
// firewall would stop the packets of somebody else.
func RequireNamespace(t testing.TB) {
	t.Helper()
	if os.Getenv("AXION_NETNS") == "" {
		t.Skip("needs a private network namespace (make test)")
	}
	network.Lock()
	defer network.Unlock()
	if network.users == 0 {
		f, err := os.OpenFile(filepath.Join(os.TempDir(), "axion-network.lock"), os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		network.file = f
	}
	network.users++
	t.Cleanup(func() {
		network.Lock()
		defer network.Unlock()
		if network.users--; network.users == 0 {
			_ = network.file.Close() // gives up the lock
		}
	})
}

// Certificate issues a certificate for names and addresses from an intermediate
// authority. It returns PEM: the certificate, that of the intermediate, that of
// the root, and the key.
func Certificate(t testing.TB, until time.Time, names ...string) (leaf, intermediate, root, key string) {
	t.Helper()
	type issuer struct {
		cert *x509.Certificate
		key  *ecdsa.PrivateKey
	}
	serial := int64(0)
	issue := func(name string, by *issuer, names []string) issuer {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		serial++
		c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, NotBefore: until.Add(-90 * 24 * time.Hour), NotAfter: until,
			BasicConstraintsValid: true, IsCA: len(names) == 0, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
		for _, n := range names {
			if ip := net.ParseIP(n); ip != nil {
				c.IPAddresses = append(c.IPAddresses, ip)
			} else {
				c.DNSNames = append(c.DNSNames, n)
			}
		}
		if by == nil {
			by = &issuer{c, k}
		}
		der, err := x509.CreateCertificate(rand.Reader, c, by.cert, k.Public(), by.key)
		if err != nil {
			t.Fatal(err)
		}
		if c, err = x509.ParseCertificate(der); err != nil {
			t.Fatal(err)
		}
		return issuer{c, k}
	}
	ca := issue("Test Root", nil, nil)
	sub := issue("Test Issuing CA", &ca, nil)
	end := issue("router", &sub, names)
	der, err := x509.MarshalECPrivateKey(end.key)
	if err != nil {
		t.Fatal(err)
	}
	enc := func(kind string, b []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}))
	}
	return enc("CERTIFICATE", end.cert.Raw), enc("CERTIFICATE", sub.cert.Raw), enc("CERTIFICATE", ca.cert.Raw), enc("EC PRIVATE KEY", der)
}

// PEM encodes a certificate, such as that of a test server.
func PEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// Terminal returns both ends of a terminal.
func Terminal(t *testing.T) (master, tty *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skip("no terminals here:", err)
	}
	t.Cleanup(func() { _ = master.Close() })
	c, err := master.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	err2 := c.Control(func(fd uintptr) {
		if err = unix.IoctlSetPointerInt(int(fd), unix.TIOCSPTLCK, 0); err == nil {
			n, err = unix.IoctlGetInt(int(fd), unix.TIOCGPTN)
		}
	})
	if err := errors.Join(err, err2); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("/dev/pts/%d", n)
	tty, err = os.OpenFile(name, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tty.Close() })
	return master, tty
}

// SSHKey returns a new private key as ssh-keygen writes it, and its public key.
func SSHKey(t *testing.T, passphrase string) (private, public string) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "test")
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, "test", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
}
