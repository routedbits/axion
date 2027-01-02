package cli

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/config"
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
	nameless, _, _, namelessKey := testutil.Certificate(t, time.Now().Add(time.Hour))
	paste(nameless + namelessKey)
	r.contains(r.run("load certificate client"), "Certificate for CN=router")
	paste(leaf + expiredKey)
	r.fails("load certificate web", "does not belong")
	r.fails("load certificate", "usage")
}

func TestLoadAuthority(t *testing.T) {
	r := newRig(t)
	leaf, intermediate, root, key := testutil.Certificate(t, time.Now().Add(48*time.Hour), "r1.example.net")
	_, _, next, _ := testutil.Certificate(t, time.Now().Add(96*time.Hour))
	paste := func(text string) { r.ReadBlock = func() (string, error) { return text, nil } }
	r.run("configure")
	paste(root + next)
	r.contains(r.run("load certificate-authority internal"), "Authority CN=Test Root, valid until ", "SHA-256 ", "load complete")
	r.contains(r.run("commit"), "commit complete")
	if out := r.run("show system certificate-authority internal"); strings.Count(out, "BEGIN CERTIFICATE") != 2 {
		t.Errorf("candidate:\n%s", out)
	}
	if l, _ := r.Complete(t.Context(), "load certificate-authority "); !slices.ContainsFunc(l, func(c config.Candidate) bool { return c.Word == "internal" }) {
		t.Errorf("the authority is not completed: %+v", l)
	}
	paste(leaf)
	r.fails("load certificate-authority internal", "certificate 1 (CN=router) is not that of a certificate authority")
	paste(root + intermediate)
	r.fails("load certificate-authority internal", "certificate 2 (CN=Test Issuing CA) was issued by certificate 1 (CN=Test Root)")
	paste(root + key)
	r.fails("load certificate-authority internal", "private key")
	r.fails("load certificate-authority", "usage")
	_, _, expired, _ := testutil.Certificate(t, time.Now().Add(-time.Hour))
	paste(expired)
	r.contains(r.run("load certificate-authority internal"), "Warning: this certificate has expired")
}

func TestLoadBackupKey(t *testing.T) {
	r := newRig(t)
	private, public := testutil.SSHKey(t, "")
	paste := func(text string) { r.ReadBlock = func() (string, error) { return text, nil } }
	r.run("configure", "set system backup g url git@git.example.net:x.git")
	paste(private)
	if l, _ := r.Complete(t.Context(), "load backup-key "); !slices.ContainsFunc(l, func(c config.Candidate) bool { return c.Word == "g" }) {
		t.Errorf("a backup that is not committed yet is not completed: %+v", l)
	}
	if l, _ := r.Complete(t.Context(), "load backup-key g "); len(l) != 1 || l[0].Word != "<enter>" {
		t.Errorf("after the name: %+v", l)
	}
	r.contains(r.run("load backup-key g"), "Public key: "+public, "load complete")
	r.contains(r.run("commit"), "commit complete")
	if out := r.run("show system backup g"); !strings.Contains(out, "private-key") {
		t.Errorf("candidate:\n%s", out)
	}
	paste(public)
	r.fails("load backup-key g", "not a private key")
	r.fails("load backup-key", "usage")
	r.fails("load backup-key typo", "system backup typo")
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

// TestPastedZone: tabs separate its words, and a line that begins with one means something
// else than a line without.
func TestPastedZone(t *testing.T) {
	cl, m := socket(t)
	c := newConsole()
	done := make(chan error, 1)
	go func() { done <- Interact(t.Context(), cl, c, OpenFile) }()
	c.waitFor(t, "root@r1> ")
	c.press(t, "request dns load ns1 example.net\r")
	c.waitFor(t, "end input]")
	c.press(t, "www\tA\t192.0.2.1\r\tAAAA 2001:db8::1\r\x04")
	c.waitFor(t, "load complete")
	c.press(t, "exit\r")
	if err := within(t, done); err != nil {
		t.Error(err)
	}
	if got := fmt.Sprint(m.Calls); !strings.Contains(got, "www\tA\t192.0.2.1\n\tAAAA 2001:db8::1\n") {
		t.Errorf("%q", got)
	}
}
