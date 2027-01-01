// Package sshd serves the command line over SSH. There is no shell of the
// operating system behind it, no forwarding and no file transfer: a client can
// only do what its user may do on the console.
package sshd

import (
	"cmp"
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
	"net/netip"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/supervise"
)

const (
	loginTime = 30 * time.Second
	maxTries  = 3
	// Those who have logged in, and those who have not, do not take places
	// from each other.
	maxConnections = 32
	maxPerUser     = 8
	maxPending     = 32
	maxPerSource   = 8 // of the latter
	// farewell is how long a session has to tell its user that somebody has ended it.
	farewell      = 10 * time.Second
	keepalive     = 30 * time.Second
	keepaliveLost = 3
)

// Session is what a client asked for.
type Session struct {
	io.ReadWriter
	Errors io.Writer
	User   string
	From   string // address of the client
	// Credential is what the user has logged in with.
	Credential auth.Credential
	// Link is the connection, which can have several sessions.
	Link *auth.Link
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
	// Keepalive is how often to check that the client is there and may still
	// be, 0 for the default.
	Keepalive time.Duration
	// Farewell is how long sessions may take to end when somebody wants that, 0 for the default.
	Farewell time.Duration

	listeners api.Sockets
	mu        sync.Mutex
	options   system.SSHOptions
	active    map[string]int // connections of each user
	places    int            // all of them
	pending   []*pending     // the oldest first
}

// pending is a client that has not logged in yet.
type pending struct {
	net.Conn
	source  netip.Prefix
	evicted bool // to make room for another one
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
		if p := s.admit(c); p != nil {
			supervise.Go("ssh", func() { s.connection(p) })
		} else {
			_ = c.Close()
		}
	}
}

// admit gives a new client the time to log in, or returns nil. If there are too
// many, the one that takes the longest has to go: whoever wants to keep others
// out must open connections faster than they can log in.
func (s *Server) admit(c net.Conn) *pending {
	if s.Auth.Admit(c.RemoteAddr().String()) != nil {
		return nil
	}
	p := &pending{Conn: c}
	p.source, _ = auth.SourceOf(c.RemoteAddr().String())
	s.mu.Lock()
	defer s.mu.Unlock()
	same := 0
	for _, o := range s.pending {
		if o.source == p.source {
			same++
		}
	}
	if same >= maxPerSource {
		return nil
	}
	if len(s.pending) >= maxPending {
		s.pending[0].evicted = true
		_ = s.pending[0].Close()
		s.pending = s.pending[1:]
	}
	s.pending = append(s.pending, p)
	return p
}

// enter ends the login of a client. It tells whether the client has a place
// now, which must be returned with leave, or had to go.
func (s *Server) enter(p *pending, user string, ok bool) (entered, evicted bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = slices.DeleteFunc(s.pending, func(o *pending) bool { return o == p })
	if p.evicted || !ok || s.places >= maxConnections || s.active[user] >= maxPerUser {
		return false, p.evicted
	}
	if s.active == nil {
		s.active = map[string]int{}
	}
	s.places++
	s.active[user]++
	return true, false
}

func (s *Server) leave(user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.places--
	if s.active[user]--; s.active[user] == 0 {
		delete(s.active, user)
	}
}

// config returns the settings for a new connection. It notes the last user that
// was tried, whether passwords were, and what the login succeeded with.
func (s *Server) config(from net.Conn, user *string, guessed *bool, credential *auth.Credential) *ssh.ServerConfig {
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
		MaxAuthTries:    maxTries,
		ServerVersion:   "SSH-2.0-Axion",
		AuthLogCallback: func(c ssh.ConnMetadata, _ string, _ error) { *user = c.User() },
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			// Whether the client has the private key is checked after this.
			if !s.Auth.Valid(c.User(), auth.KeyCredential(key)) {
				return nil, auth.ErrDenied
			}
			return nil, nil
		},
		VerifiedPublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey, p *ssh.Permissions, _ string) (*ssh.Permissions, error) {
			*credential = auth.KeyCredential(key)
			return p, nil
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
			*guessed = true
			got, lockedOut, err := s.Auth.Verify(from.RemoteAddr().String(), auth.Attempt{Service: auth.SSH, User: c.User()}, string(password))
			if lockedOut {
				s.Log.Warn("too many failed logins, refusing more for a while", "from", from.RemoteAddr().String())
			}
			*credential = got
			return nil, err
		}
	}
	c.AddHostKey(s.Key)
	return c
}

func (s *Server) connection(c *pending) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(loginTime))
	user := "" // the last one that was tried
	guessed := false
	var credential auth.Credential
	config := s.config(c, &user, &guessed, &credential)
	conn, channels, requests, err := ssh.NewServerConn(c, config)
	entered, evicted := s.enter(c, user, err == nil)
	if evicted {
		s.Log.Warn("SSH login given up for newer ones", "from", c.RemoteAddr().String())
		return
	}
	if err != nil {
		s.Log.Warn("SSH login failed", "from", c.RemoteAddr().String(), "error", err)
		// Wrong passwords have been counted, one by one.
		if !guessed && s.Auth.Record(c.RemoteAddr().String(), auth.Attempt{Service: auth.SSH, User: user}, false) {
			s.Log.Warn("too many failed logins, refusing more for a while", "from", c.RemoteAddr().String())
		}
		return
	}
	if !entered {
		s.Log.Warn("too many SSH connections", "user", conn.User(), "from", c.RemoteAddr().String())
		return
	}
	defer s.leave(user)
	_ = c.SetDeadline(time.Time{})
	s.Auth.Record(c.RemoteAddr().String(), auth.Attempt{Service: auth.SSH, User: user}, true)
	log := s.Log.With("user", conn.User(), "from", c.RemoteAddr().String())
	log.Info("SSH login")
	defer log.Info("SSH logout")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	supervise.Go("ssh", func() { ssh.DiscardRequests(requests) })
	supervise.Go("ssh", func() { s.probe(ctx, conn, credential) })
	link := s.Auth.Join(conn.User(), auth.Host(c.RemoteAddr().String()))
	defer s.Auth.Leave(link)
	supervise.Go("ssh", func() {
		select {
		case <-ctx.Done():
			return
		case <-link.Gone():
		}
		select {
		case <-ctx.Done():
		case <-time.After(cmp.Or(s.Farewell, farewell)):
			_ = conn.Close()
		}
	})
	var sessions sync.WaitGroup
	open := make(chan struct{}, 4)
	for ch := range channels {
		if ch.ChannelType() != "session" {
			_ = ch.Reject(ssh.Prohibited, "only sessions are possible")
			continue
		}
		select {
		case <-link.Gone():
			_ = ch.Reject(ssh.Prohibited, "this login was ended")
			continue
		default:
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
		sessions.Add(1)
		supervise.Go("ssh", func() {
			defer sessions.Done()
			defer func() { <-open }()
			s.session(ctx, &Session{ReadWriter: channel, Errors: channel.Stderr(), User: conn.User(), From: auth.Host(c.RemoteAddr().String()), Credential: credential, Link: link}, channel, reqs)
		})
	}
	cancel()
	sessions.Wait()
}

// probe closes connections to clients that have disappeared, and of users who
// could not log in like that any more.
func (s *Server) probe(ctx context.Context, conn ssh.Conn, credential auth.Credential) {
	answers := make(chan struct{}, 1)
	lost := 0
	t := time.NewTicker(cmp.Or(s.Keepalive, keepalive))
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
		if !s.Auth.Valid(conn.User(), credential) {
			s.Log.Info("the password or key of an SSH login is not valid any more", "user", conn.User())
			_ = conn.Close()
			return
		}
		if lost++; lost > keepaliveLost {
			_ = conn.Close()
			return
		}
		if lost == 1 { // the others are still waiting
			supervise.Go("ssh", func() {
				if _, _, err := conn.SendRequest("keepalive@openssh.com", true, nil); err == nil {
					answers <- struct{}{}
				}
			})
		}
	}
}

// serve runs a session. A bug in a command must not end the daemon.
func (s *Server) serve(ctx context.Context, sess *Session) (err error) {
	defer func() {
		if p := recover(); p != nil {
			s.Log.Error("a command failed", "user", sess.User, "panic", p, "stack", string(debug.Stack()))
			err = errors.New("internal error, see the log")
		}
	}()
	return s.Serve(ctx, sess)
}

func (s *Server) session(ctx context.Context, sess *Session, ch ssh.Channel, reqs <-chan *ssh.Request) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	started := false
	done := make(chan struct{})
	start := func() {
		started = true
		supervise.Go("ssh", func() {
			defer close(done)
			status := struct{ Status uint32 }{}
			if err := s.serve(ctx, sess); err != nil {
				_, _ = fmt.Fprintf(sess.Errors, "error: %v\r\n", err)
				status.Status = 1
			}
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(status))
			_ = ch.Close()
		})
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
		select {
		case <-sess.Link.Gone():
			ok = ok && r.Type != "exec" && r.Type != "shell"
		default:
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
