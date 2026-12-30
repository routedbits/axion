package sshd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jvoss/axion/internal/auth"
	"github.com/jvoss/axion/internal/config"
	"github.com/jvoss/axion/internal/features/system"
	"github.com/jvoss/axion/internal/testutil"
)

func signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type rig struct {
	*Server
	t    *testing.T
	addr string
	key  ssh.Signer
}

func start(t *testing.T, serve func(context.Context, *Session) error) *rig {
	t.Helper()
	file := filepath.Join(t.TempDir(), "key")
	host, err := HostKey(file)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := HostKey(file); err != nil || !bytes.Equal(again.PublicKey().Marshal(), host.PublicKey().Marshal()) {
		t.Fatalf("the host key must stay: %v", err)
	}
	key := signer(t)
	hash, err := auth.HashPassword("long enough")
	if err != nil {
		t.Fatal(err)
	}
	c := testutil.Config(t, system.Feature{}.Schema(), fmt.Sprintf(`system { login { user jo { class super-user; authentication {
  encrypted-password %q; ssh-key %q; } } } }`, hash, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key.PublicKey())))))
	a := auth.New(func() *config.Node { return c })
	a.FailDelay = 0
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{&Server{Auth: a, Key: host, Log: slog.New(slog.DiscardHandler), Serve: serve}, t, l.Addr().String(), key}
	_ = l.Close()
	if err := r.Listen([]string{r.addr}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Listen(nil) })
	return r
}

func (r *rig) dial(change func(*ssh.ClientConfig)) (*ssh.Client, error) {
	c := &ssh.ClientConfig{User: "jo", Auth: []ssh.AuthMethod{ssh.PublicKeys(r.key)}, HostKeyCallback: ssh.FixedHostKey(r.Key.PublicKey()), Timeout: 5 * time.Second}
	if change != nil {
		change(c)
	}
	return ssh.Dial("tcp", r.addr, c)
}

func (r *rig) must(change func(*ssh.ClientConfig)) *ssh.Client {
	r.t.Helper()
	c, err := r.dial(change)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestCommandAndTerminal(t *testing.T) {
	r := start(t, func(ctx context.Context, s *Session) error {
		switch s.Command {
		case "fail":
			return errors.New("no luck")
		case "copy":
			_, err := io.Copy(s, s)
			return err
		case "":
			for range 100 {
				if w, h := s.Size(); w == 120 {
					_, _ = fmt.Fprintf(s, "%s %v %dx%d", s.User, s.Terminal, w, h)
					<-ctx.Done()
					return nil
				}
				time.Sleep(10 * time.Millisecond)
			}
			return errors.New("not resized")
		}
		return nil
	})
	c := r.must(nil)
	run := func(command, in string) (out, errs string, err error) {
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		s.Stdin, s.Stdout, s.Stderr = strings.NewReader(in), &stdout, &stderr
		err = s.Run(command)
		return stdout.String(), stderr.String(), err
	}
	if out, _, err := run("copy", "piped"); err != nil || out != "piped" {
		t.Errorf("%q, %v", out, err)
	}
	var exit *ssh.ExitError
	if _, errs, err := run("fail", ""); !errors.As(err, &exit) || exit.ExitStatus() != 1 || !strings.Contains(errs, "no luck") {
		t.Errorf("%q, %v", errs, err)
	}

	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, _ := s.StdoutPipe()
	if err := errors.Join(s.RequestPty("xterm", 24, 80, nil), s.Shell(), s.WindowChange(40, 120)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 14)
	if _, err := io.ReadFull(out, buf); err != nil || string(buf) != "jo true 120x40" {
		t.Errorf("%q, %v", buf, err)
	}
}

func TestOnlySessions(t *testing.T) {
	r := start(t, func(context.Context, *Session) error { return nil })
	c := r.must(nil)
	if _, err := c.Dial("tcp", "127.0.0.1:1"); err == nil || !strings.Contains(err.Error(), "only sessions") {
		t.Errorf("forwarding: %v", err)
	}
	if _, err := c.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Error("remote forwarding is possible")
	}
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RequestSubsystem("sftp"); err == nil {
		t.Error("sftp is possible")
	}
}

func TestAlgorithms(t *testing.T) {
	r := start(t, func(context.Context, *Session) error { return nil })
	classical := func(c *ssh.ClientConfig) { c.KeyExchanges = []string{ssh.KeyExchangeCurve25519} }
	if _, err := r.dial(classical); err == nil {
		t.Error("a classical key exchange must be refused by default")
	}
	r.Configure(system.SSHOptions{ClassicalKEX: true})
	r.must(classical)
	weak := func(c *ssh.ClientConfig) { c.Ciphers = []string{ssh.CipherAES128CTR} }
	if _, err := r.dial(weak); err == nil {
		t.Error("a cipher without authentication was accepted")
	}
}

func TestWhoMayLogIn(t *testing.T) {
	r := start(t, func(context.Context, *Session) error { return nil })
	password := func(p string) func(*ssh.ClientConfig) {
		return func(c *ssh.ClientConfig) { c.Auth = []ssh.AuthMethod{ssh.Password(p)} }
	}
	if _, err := r.dial(password("long enough")); err == nil {
		t.Error("passwords must be refused by default")
	}
	r.Configure(system.SSHOptions{Passwords: true})
	r.must(password("long enough"))
	if _, err := r.dial(password("wrong password")); err == nil {
		t.Error("wrong password accepted")
	}
	if _, err := r.dial(func(c *ssh.ClientConfig) { c.User = "al" }); err == nil {
		t.Error("a key must not work for another user")
	}
	for range 6 { // the default
		if _, err := r.dial(func(c *ssh.ClientConfig) { c.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer(t))} }); err == nil {
			t.Fatal("unknown key accepted")
		}
	}
	if _, err := r.dial(nil); err == nil {
		t.Error("a source that guesses must be locked out for a while")
	}
	if l, _ := r.Auth.Sources(); len(l) != 1 || l[0].Service != "ssh" || l[0].User != "jo" || l[0].LockedUntil.IsZero() {
		t.Errorf("sources %+v", l)
	}
}
