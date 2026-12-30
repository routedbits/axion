package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/testutil"
)

func TestLoadCertificate(t *testing.T) {
	r := newRig(t)
	leaf, intermediate, _, key := testutil.Certificate(t, time.Now().Add(48*time.Hour), "r1.example.net", "192.0.2.1")
	paste := func(text string) { r.ReadBlock = func() (string, error) { return text, nil } }
	r.run("configure", "set system certificate web acme domain r1.example.net", "set system services api certificate web")
	paste(key + intermediate + leaf)
	// It takes the place of the one from Let's Encrypt.
	r.contains(r.run("load certificate web"), "Certificate for r1.example.net 192.0.2.1", "Issued by CN=Test Issuing CA", "load complete")
	out := r.run("show system certificate web")
	r.contains(out, "BEGIN CERTIFICATE", "private-key ")
	if strings.Contains(out, "acme") || strings.Count(out, "BEGIN CERTIFICATE") != 2 {
		t.Errorf("candidate:\n%s", out)
	}
	r.contains(r.run("commit"), "commit complete")

	expired, _, _, expiredKey := testutil.Certificate(t, time.Now().Add(-time.Hour), "r1.example.net")
	paste(expired + expiredKey)
	r.contains(r.run("load certificate web"), "Warning: this certificate has expired")
	paste(leaf + expiredKey)
	r.fails("load certificate web", "does not belong")
	r.fails("load certificate", "usage")
}

// TestPastedKeyIsNotRecalled: the arrow keys must not bring back a private key.
func TestPastedKeyIsNotRecalled(t *testing.T) {
	leaf, _, _, key := testutil.Certificate(t, time.Now().Add(time.Hour), "r1.example.net")
	c, leave := session(t)
	c.press(t, "configure\r")
	c.waitFor(t, "# ")
	c.press(t, "load certificate web\r")
	c.waitFor(t, "end input]")
	c.press(t, strings.ReplaceAll(leaf+key, "\n", "\r")+"\x04")
	c.waitFor(t, "load complete")
	before := len(c.text())
	c.press(t, "\x1b[A\x15show system services | display set\r")
	c.waitFor(t, "display set\r\n")
	if !strings.Contains(c.text()[before:], "load certificate web") || strings.Contains(c.text()[before:], "-----END EC") {
		t.Errorf("not the last command:\n%s", c.text()[before:])
	}
	c.press(t, "rollback 0\rexit\r")
	leave()
}
