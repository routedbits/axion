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
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/testutil"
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
	t       *testing.T
	addr    string
	key     ssh.Signer
	running *atomic.Pointer[config.Node]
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
	running := &atomic.Pointer[config.Node]{}
	running.Store(c)
	a := auth.New(running.Load)
	a.FailDelay = 0
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{&Server{Auth: a, Key: host, Log: slog.New(slog.DiscardHandler), Serve: serve, Keepalive: 20 * time.Millisecond}, t, l.Addr().String(), key, running}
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
					_, _ = fmt.Fprintf(s, "%s@%s %v %dx%d", s.User, s.From, s.Terminal, w, h)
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
	buf := make([]byte, 24)
	if _, err := io.ReadFull(out, buf); err != nil || string(buf) != "jo@127.0.0.1 true 120x40" {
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
	// The server notes how a login went only after the client knows.
	noted := func(what string, f func([]auth.Source) bool) {
		t.Helper()
		for end := time.Now().Add(30 * time.Second); ; time.Sleep(time.Millisecond) {
			l, _ := r.Auth.Sources()
			if f(l) {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("%s is not noted: %+v", what, l)
			}
		}
	}
	failures := 0
	refused := func(what string, change func(*ssh.ClientConfig)) {
		t.Helper()
		if _, err := r.dial(change); err == nil {
			t.Fatalf("accepted: %s", what)
		}
		failures++
		noted(what, func(l []auth.Source) bool { return len(l) == 1 && l[0].Failures == failures })
	}
	refused("a password, by default", password("long enough"))
	r.Configure(system.SSHOptions{Passwords: true})
	r.must(password("long enough"))
	noted("a login", func(l []auth.Source) bool { return len(l) == 0 })
	failures = 0
	refused("a wrong password", password("wrong password"))
	refused("a key for another user", func(c *ssh.ClientConfig) { c.User = "al" })
	for failures < 6 { // the default
		refused("an unknown key", func(c *ssh.ClientConfig) { c.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer(t))} })
	}
	if _, err := r.dial(nil); err == nil {
		t.Error("a source that guesses must be locked out for a while")
	}
	if l, _ := r.Auth.Sources(); len(l) != 1 || l[0].Service != "ssh" || l[0].User != "jo" || l[0].LockedUntil.IsZero() {
		t.Errorf("sources %+v", l)
	}
}

// Each guess counts, however many of them are made on one connection.
func TestEachPasswordCounts(t *testing.T) {
	r := start(t, func(context.Context, *Session) error { return nil })
	r.Configure(system.SSHOptions{Passwords: true})
	guesses := 0
	guess := func(c *ssh.ClientConfig) {
		c.Auth = []ssh.AuthMethod{ssh.RetryableAuthMethod(ssh.PasswordCallback(func() (string, error) { guesses++; return "wrong", nil }), 3)}
	}
	for range 2 {
		if _, err := r.dial(guess); err == nil {
			t.Fatal("wrong password accepted")
		}
	}
	if l, _ := r.Auth.Sources(); guesses != 6 || len(l) != 1 || l[0].Failures != 6 || l[0].LockedUntil.IsZero() {
		t.Errorf("%d guesses, sources %+v", guesses, l)
	}
}

// Taking a key away ends what was opened with it.
func TestRemovedKeyEndsConnection(t *testing.T) {
	ended := make(chan struct{})
	r := start(t, func(ctx context.Context, s *Session) error {
		_, _ = io.WriteString(s, "ready")
		<-ctx.Done()
		close(ended)
		return nil
	})
	c := r.must(nil)
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, _ := s.StdoutPipe()
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(out, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	select {
	case <-ended:
		t.Fatal("ended without a reason")
	default:
	}
	changed := r.running.Load().Clone()
	if err := changed.Delete([]string{"system", "login", "user", "jo", "authentication", "ssh-key"}); err != nil {
		t.Fatal(err)
	}
	r.running.Store(changed)
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("the connection outlived its key")
	}
}

// Clients that never log in cannot keep others out.
func TestIdleClients(t *testing.T) {
	r := start(t, func(context.Context, *Session) error { return nil })
	idle := func(from string) net.Conn {
		t.Helper()
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
		c, err := d.Dial("tcp", r.addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	served := func(c net.Conn) bool {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := io.ReadFull(c, make([]byte, 7)) // SSH-2.0
		return err == nil
	}
	for i := range maxPerSource {
		if !served(idle("127.0.0.2")) {
			t.Fatalf("connection %d was refused", i)
		}
	}
	if served(idle("127.0.0.2")) {
		t.Error("one source has too many places")
	}
	for i := range 2 * maxPending {
		if !served(idle(fmt.Sprintf("127.0.1.%d", i+1))) {
			t.Fatalf("source %d was refused", i)
		}
	}
	r.must(nil)
	if n := func() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.pending) }(); n > maxPending {
		t.Errorf("%d clients wait", n)
	}
	// They have lost their places to others, and have not guessed.
	if l, _ := r.Auth.Sources(); len(l) != 0 {
		t.Errorf("sources %+v", l)
	}
}

// Users who are logged in do not wait behind those who are not, but there is a
// limit for them, too.
func TestTooManyConnections(t *testing.T) {
	r := start(t, func(context.Context, *Session) error { return nil })
	for range maxPerUser {
		// The client is logged in before the server has counted it. A session
		// shows that it has.
		if _, err := r.must(nil).NewSession(); err != nil {
			t.Fatal(err)
		}
	}
	c, err := r.dial(nil)
	if err == nil {
		defer func() { _ = c.Close() }()
		if _, err = c.NewSession(); err == nil {
			t.Error("one more")
		}
	}
}

// One user cannot take all places, and there is a limit for all together.
func TestPlacesForEachUser(t *testing.T) {
	s := &Server{}
	enter := func(user string) bool {
		entered, _ := s.enter(&pending{}, user, true)
		return entered
	}
	for i := range maxConnections + 10 {
		if enter("jo") != (i < maxPerUser) {
			t.Fatalf("connection %d", i+1)
		}
	}
	others := 0
	for i := range maxConnections {
		if enter(fmt.Sprint("user", i)) {
			others++
		}
	}
	if others != maxConnections-maxPerUser {
		t.Errorf("%d places for others", others)
	}
	s.leave("jo")
	if !enter("jo") {
		t.Error("a place is not given back")
	}
}

func TestPanicEndsOnlyTheSession(t *testing.T) {
	r := start(t, func(_ context.Context, s *Session) error {
		if s.Command == "bad" {
			panic("a bug")
		}
		return nil
	})
	c := r.must(nil)
	for command, want := range map[string]string{"bad": "error: internal error, see the log\r\n", "good": ""} {
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		if out, _ := s.CombinedOutput(command); string(out) != want {
			t.Errorf("%s: %q", command, out)
		}
	}
}
