// Package sshd serves the command line over SSH. There is no shell of the
// operating system behind it, no forwarding and no file transfer: a client can
// only do what its user may do on the console.
package sshd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jvoss/axion/internal/api"
	"github.com/jvoss/axion/internal/auth"
	"github.com/jvoss/axion/internal/engine"
	"github.com/jvoss/axion/internal/features/system"
)

const (
	loginTime      = 30 * time.Second
	maxTries       = 3
	maxConnections = 32
	keepalive      = 30 * time.Second
	keepaliveLost  = 3

	// A source that fails this often has to wait.
	maxFailures = 6
	penalty     = 10 * time.Minute
	maxSources  = 4096
)

// Session is what a client asked for.
type Session struct {
	io.ReadWriter
	Errors io.Writer
	User   string
	// Command is empty for an interactive session.
	Command string
	// Terminal is set if the client has one. It is in raw mode.
	Terminal bool

	mu            sync.Mutex
	width, height int
}

// Size returns the size of the terminal, or zeros.
func (s *Session) Size() (width, height int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.width, s.height
}

func (s *Session) resize(width, height uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.width, s.height = int(min(width, 1000)), int(min(height, 1000))
}

// Server implements system.SSH.
type Server struct {
	Auth *auth.Authenticator
	Key  ssh.Signer
	Log  *slog.Logger
	// Serve runs a session until it ends.
	Serve func(ctx context.Context, s *Session) error

	listeners api.Sockets
	mu        sync.Mutex
	options   system.SSHOptions
	active    int
	failures  map[string]failure
}

type failure struct {
	count int
	until time.Time
}

// Listen implements system.Listener.
func (s *Server) Listen(addrs []string) error { return s.listeners.Set(addrs, s.accept) }

// Configure implements system.SSH.
func (s *Server) Configure(o system.SSHOptions) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.options = o
}

func (s *Server) accept(l net.Listener) {
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			s.Log.Error("cannot accept SSH connections", "error", err)
			time.Sleep(time.Second)
			continue
		}
		if !s.admit(c.RemoteAddr()) {
			_ = c.Close()
			continue
		}
		go func() {
			defer s.leave()
			s.connection(c)
		}()
	}
}

func host(a net.Addr) string {
	h, _, _ := net.SplitHostPort(a.String())
	return h
}

func (s *Server) admit(from net.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.failures[host(from)]
	if s.active >= maxConnections || f.count >= maxFailures && time.Now().Before(f.until) {
		return false
	}
	s.active++
	return true
}

func (s *Server) leave() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active--
}

// failed counts a connection without login, or forgets the source.
func (s *Server) failed(from net.Addr, failed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, now := host(from), time.Now()
	if !failed {
		delete(s.failures, h)
		return
	}
	for k, f := range s.failures {
		if now.After(f.until) {
			delete(s.failures, k)
		}
	}
	if s.failures == nil || len(s.failures) >= maxSources {
		s.failures = map[string]failure{}
	}
	s.failures[h] = failure{s.failures[h].count + 1, now.Add(penalty)}
}

// config returns the settings for a new connection.
func (s *Server) config() *ssh.ServerConfig {
	s.mu.Lock()
	o := s.options
	s.mu.Unlock()
	c := &ssh.ServerConfig{
		Config: ssh.Config{
			// Recorded traffic must stay secret even if there are quantum
			// computers one day. This hybrid is as strong as its better half.
			KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519},
			Ciphers:      []string{ssh.CipherChaCha20Poly1305, ssh.CipherAES256GCM, ssh.CipherAES128GCM}, // all authenticated
			MACs:         []string{ssh.HMACSHA256ETM, ssh.HMACSHA512ETM},                                 // unused with these ciphers
		},
		PublicKeyAuthAlgorithms: []string{
			ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256,
			ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
		},
		MaxAuthTries:  maxTries,
		ServerVersion: "SSH-2.0-Axion",
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if !s.Auth.HasKey(c.User(), key) {
				return nil, auth.ErrDenied
			}
			return nil, nil
		},
	}
	if o.Banner != "" {
		c.BannerCallback = func(ssh.ConnMetadata) string { return strings.ReplaceAll(o.Banner, "\n", "\r\n") }
	}
	if o.ClassicalKEX {
		c.KeyExchanges = append(c.KeyExchanges, ssh.KeyExchangeCurve25519)
	}
	if o.Passwords {
		c.PasswordCallback = func(c ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			token, _, err := s.Auth.Login(c.User(), string(password))
			if err == nil {
				s.Auth.Logout(token) // sessions get their own
			}
			return nil, err
		}
	}
	c.AddHostKey(s.Key)
	return c
}

func (s *Server) connection(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(loginTime))
	conn, channels, requests, err := ssh.NewServerConn(c, s.config())
	if err != nil {
		s.failed(c.RemoteAddr(), true)
		s.Log.Warn("SSH login failed", "from", c.RemoteAddr().String(), "error", err)
		return
	}
	_ = c.SetDeadline(time.Time{})
	s.failed(c.RemoteAddr(), false)
	log := s.Log.With("user", conn.User(), "from", c.RemoteAddr().String())
	log.Info("SSH login")
	defer log.Info("SSH logout")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go ssh.DiscardRequests(requests)
	go s.probe(ctx, conn)
	var sessions sync.WaitGroup
	open := make(chan struct{}, 4)
	for ch := range channels {
		if ch.ChannelType() != "session" {
			_ = ch.Reject(ssh.Prohibited, "only sessions are possible")
			continue
		}
		select {
		case open <- struct{}{}:
		default:
			_ = ch.Reject(ssh.ResourceShortage, "too many sessions")
			continue
		}
		channel, reqs, err := ch.Accept()
		if err != nil {
			break
		}
		sessions.Go(func() {
			defer func() { <-open }()
			s.session(ctx, conn.User(), channel, reqs)
		})
	}
	cancel()
	sessions.Wait()
}

// probe closes connections to clients that have disappeared.
func (s *Server) probe(ctx context.Context, conn ssh.Conn) {
	answers := make(chan struct{}, 1)
	lost := 0
	t := time.NewTicker(keepalive)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-answers:
			lost = 0
			continue
		case <-t.C:
		}
		if lost++; lost > keepaliveLost {
			_ = conn.Close()
			return
		}
		if lost == 1 { // the others are still waiting
			go func() {
				if _, _, err := conn.SendRequest("keepalive@openssh.com", true, nil); err == nil {
					answers <- struct{}{}
				}
			}()
		}
	}
}

func (s *Server) session(ctx context.Context, user string, ch ssh.Channel, reqs <-chan *ssh.Request) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	sess := &Session{ReadWriter: ch, Errors: ch.Stderr(), User: user}
	started := false
	done := make(chan struct{})
	start := func() {
		started = true
		go func() {
			defer close(done)
			status := struct{ Status uint32 }{}
			if err := s.Serve(ctx, sess); err != nil {
				_, _ = fmt.Fprintf(sess.Errors, "error: %v\r\n", err)
				status.Status = 1
			}
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(status))
			_ = ch.Close()
		}()
	}
	for r := range reqs {
		ok := false
		switch r.Type {
		case "pty-req":
			var p struct {
				Term                          string
				Width, Height, PixelW, PixelH uint32
				Modes                         string
			}
			if ok = !started && ssh.Unmarshal(r.Payload, &p) == nil; ok {
				sess.Terminal = true
				sess.resize(p.Width, p.Height)
			}
		case "window-change":
			var p struct{ Width, Height, PixelW, PixelH uint32 }
			if ok = ssh.Unmarshal(r.Payload, &p) == nil; ok {
				sess.resize(p.Width, p.Height)
			}
		case "exec":
			var p struct{ Command string }
			if ok = !started && ssh.Unmarshal(r.Payload, &p) == nil && p.Command != ""; ok {
				sess.Command = p.Command
			}
		case "shell":
			ok = !started
		}
		if r.WantReply {
			_ = r.Reply(ok, nil)
		}
		if ok && (r.Type == "exec" || r.Type == "shell") {
			start()
		}
	}
	cancel() // the client closed the channel
	if started {
		<-done
	} else {
		_ = ch.Close()
	}
}

// HostKey loads the key that identifies the router, creating it if necessary.
func HostKey(file string) (ssh.Signer, error) {
	raw, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		var key ed25519.PrivateKey
		var block *pem.Block
		if _, key, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return nil, err
		}
		if block, err = ssh.MarshalPrivateKey(key, "axion"); err != nil {
			return nil, err
		}
		raw = pem.EncodeToMemory(block)
		err = engine.WriteFileAtomic(file, raw, 0o600)
	}
	if err != nil {
		return nil, err
	}
	key, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return key, nil
}
