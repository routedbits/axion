// Package auth authenticates users and API tokens against the running
// configuration.
package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jvoss/axion/internal/config"
)

// Class is what a user may do. Each class includes the ones before it.
type Class int

// Classes, in order of privilege.
const (
	None      Class = iota
	ReadOnly        // see state and configuration, without secrets
	Operator        // also reboot and manage software
	SuperUser       // also see secrets and change the configuration
)

var classNames = []string{"none", "read-only", "operator", "super-user"}

func (c Class) String() string { return classNames[c] }

// ClassNames lists the classes that can be assigned.
func ClassNames() []string { return classNames[1:] }

func parseClass(s string) Class {
	for i, n := range classNames {
		if n == s {
			return Class(i)
		}
	}
	return None
}

// Identity is an authenticated user or token.
type Identity struct {
	User  string
	Class Class
}

const (
	iterations  = 600_000
	hashPrefix  = "$pbkdf2-sha256$"
	minPassword = 8
	sessionLife = 12 * time.Hour
	maxSessions = 256
	minRSA      = 3072
)

var b64 = base64.RawStdEncoding

// HashPassword returns the form of a password that is stored.
func HashPassword(password string) (string, error) {
	if len(password) < minPassword {
		return "", fmt.Errorf("password is shorter than %d characters", minPassword)
	}
	salt := make([]byte, 16)
	_, _ = rand.Read(salt) // never fails, see crypto/rand
	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, sha256.Size)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s%d$%s$%s", hashPrefix, iterations, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

type passwordHash struct {
	iterations int
	salt, key  []byte
}

func parseHash(s string) (h passwordHash, err error) {
	rest, ok := strings.CutPrefix(s, hashPrefix)
	parts := strings.Split(rest, "$")
	if !ok || len(parts) != 3 {
		return h, errors.New("not a password hash; use plain-text-password to set a new password")
	}
	_, err = fmt.Sscanf(parts[0], "%d", &h.iterations)
	if err != nil || h.iterations < 1000 || h.iterations > 10_000_000 {
		return h, errors.New("password hash has a bad iteration count")
	}
	var err1, err2 error
	h.salt, err1 = b64.DecodeString(parts[1])
	h.key, err2 = b64.DecodeString(parts[2])
	if err1 != nil || err2 != nil || len(h.key) != sha256.Size {
		return h, errors.New("password hash is damaged")
	}
	return h, nil
}

// CheckHash validates the form of a stored password hash.
func CheckHash(s string) (string, error) {
	_, err := parseHash(s)
	return s, err
}

func (h passwordHash) matches(password string) bool {
	key, err := pbkdf2.Key(sha256.New, password, h.salt, h.iterations, sha256.Size)
	return err == nil && subtle.ConstantTimeCompare(key, h.key) == 1
}

// NewToken returns a random token.
func NewToken() string {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw) // never fails, see crypto/rand
	return "axt_" + base64.RawURLEncoding.EncodeToString(raw)
}

// HashToken returns the form of a token that is stored. Tokens are random, so
// a plain hash is enough.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

type session struct {
	user    string
	expires time.Time
}

// Authenticator checks credentials.
type Authenticator struct {
	// Config returns the running configuration.
	Config func() *config.Node
	// FailDelay slows down guessing.
	FailDelay time.Duration
	Now       func() time.Time

	login    sync.Mutex // one password check at a time bounds the CPU use
	mu       sync.Mutex
	sessions map[string]session // by token hash
	failed   map[netip.Prefix]failures
	failures uint64 // since the start
}

// New returns an Authenticator with safe defaults.
func New(cfg func() *config.Node) *Authenticator {
	return &Authenticator{Config: cfg, FailDelay: time.Second, Now: time.Now, sessions: map[string]session{}, failed: map[netip.Prefix]failures{}}
}

// ErrDenied does not say why, on purpose.
var ErrDenied = errors.New("login incorrect")

func (a *Authenticator) user(name string) *config.Node {
	return a.Config().Get("system", "login").Entry("user", name)
}

// HasUsers reports whether anyone can log in. Until then the console is open.
func (a *Authenticator) HasUsers() bool {
	return len(a.Config().Get("system", "login").Entries("user")) > 0
}

// dummy makes unknown users take as long as wrong passwords.
var dummy = passwordHash{iterations: iterations, salt: make([]byte, 16), key: make([]byte, sha256.Size)}

// Login checks a password and opens a session.
func (a *Authenticator) Login(name, password string) (token string, id Identity, err error) {
	return a.check(name, password, func() error { return nil }, func(bool) {})
}

func (a *Authenticator) check(name, password string, admit func() error, record func(ok bool)) (token string, id Identity, err error) {
	if err := a.verify(name, password, admit, record); err != nil {
		if errors.Is(err, ErrDenied) {
			time.Sleep(a.FailDelay) // without the lock, others must not wait for it
		}
		return "", Identity{}, err
	}
	return a.Open(name), Identity{name, parseClass(a.user(name).Str("class"))}, nil
}

func (a *Authenticator) verify(name, password string, admit func() error, record func(ok bool)) error {
	a.login.Lock()
	defer a.login.Unlock()
	if err := admit(); err != nil {
		return err
	}
	u := a.user(name)
	hash, err := parseHash(u.Get("authentication").Str("encrypted-password"))
	if err != nil {
		hash = dummy
	}
	ok := hash.matches(password) && err == nil
	record(ok)
	if !ok {
		return ErrDenied
	}
	return nil
}

// CheckKey validates a public key in the format of OpenSSH.
func CheckKey(s string) (string, error) {
	key, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil || len(options) > 0 || len(rest) > 0 {
		return "", errors.New(`not a public key, expected something like "ssh-ed25519 AAAA... name"`)
	}
	switch key.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
	case ssh.KeyAlgoRSA:
		if k, ok := key.(ssh.CryptoPublicKey).CryptoPublicKey().(*rsa.PublicKey); !ok || k.N.BitLen() < minRSA {
			return "", fmt.Errorf("RSA keys need at least %d bits; better use ed25519", minRSA)
		}
	default:
		return "", fmt.Errorf("keys of type %s are not supported", key.Type())
	}
	return strings.TrimSpace(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " " + comment), nil
}

// HasKey tells whether a user may log in with a public key.
func (a *Authenticator) HasKey(name string, key ssh.PublicKey) bool {
	for _, s := range a.user(name).Get("authentication").Strs("ssh-key") {
		k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s))
		if err == nil && subtle.ConstantTimeCompare(k.Marshal(), key.Marshal()) == 1 {
			return true
		}
	}
	return false
}

// Open opens a session for a user who has proven their identity.
func (a *Authenticator) Open(name string) (token string) {
	token = NewToken()
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.Now()
	var oldest string
	for k, s := range a.sessions {
		if now.After(s.expires) {
			delete(a.sessions, k)
		} else if oldest == "" || s.expires.Before(a.sessions[oldest].expires) {
			oldest = k
		}
	}
	if len(a.sessions) >= maxSessions {
		delete(a.sessions, oldest)
	}
	a.sessions[HashToken(token)] = session{name, now.Add(sessionLife)}
	return token
}

// Logout ends a session.
func (a *Authenticator) Logout(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, HashToken(token))
}

// Token identifies the owner of a session or API token. Rights are looked up
// every time, so changing or deleting a user takes effect at once.
func (a *Authenticator) Token(token string) (Identity, error) {
	hash := HashToken(token)
	a.mu.Lock()
	s, ok := a.sessions[hash]
	a.mu.Unlock()
	if ok && a.Now().Before(s.expires) {
		if u := a.user(s.user); u != nil {
			return Identity{s.user, parseClass(u.Str("class"))}, nil
		}
		return Identity{}, ErrDenied
	}
	for _, t := range a.Config().Get("system", "services", "api").Entries("token") {
		if subtle.ConstantTimeCompare([]byte(t.Str("hash")), []byte(hash)) == 1 {
			return Identity{"token:" + t.Key, parseClass(t.Str("class"))}, nil
		}
	}
	return Identity{}, ErrDenied
}
