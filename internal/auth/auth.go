// Package auth authenticates users and API tokens against the running
// configuration.
package auth

import (
	"bytes"
	"cmp"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/routedbits/axion/internal/config"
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
	maxPerUser  = 64 // of them, more than SSH needs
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

// Origin is where a user has logged in.
type Origin struct {
	Service string `json:"service"`        // SSH, API or Console
	From    string `json:"from,omitempty"` // address, unless on the console
}

type session struct {
	user         string
	credential   Credential
	expires      time.Time
	origin       Origin
	opened, used time.Time
	id           uint64
	link         *Link
	gone         chan struct{} // closed when it ends
}

// Login is a session of a user.
type Login struct {
	// ID tells logins apart. It is no secret, and 0 without one.
	ID    uint64 `json:"id,omitempty"`
	User  string `json:"user"`
	Class string `json:"class"`
	Origin
	Since    time.Time `json:"since,omitzero"`
	LastUsed time.Time `json:"last_used,omitzero"`
	Own      bool      `json:"own"` // of who asks
}

// Logins lists the sessions that are open, the oldest first. token is that of
// who asks.
func (a *Authenticator) Logins(token string) []Login {
	own := HashToken(token)
	out := []Login{}
	// The configuration is a copy, and it may take until the end of a commit to
	// get it. So this is done once, and nobody who logs in waits for it.
	users := a.Config().Get("system", "login")
	a.mu.Lock()
	sessions := maps.Clone(a.sessions)
	a.mu.Unlock()
	for k, s := range sessions {
		user := users.Entry("user", s.user)
		if a.Now().Before(s.expires) && s.credential.validFor(user) {
			out = append(out, Login{s.id, s.user, parseClass(user.Str("class")).String(), s.origin, s.opened, s.used, k == own})
		}
	}
	slices.SortFunc(out, func(x, y Login) int { return cmp.Or(x.Since.Compare(y.Since), strings.Compare(x.User, y.User)) })
	return out
}

// Host is the address without the port, or "" without an address.
func Host(remote string) string {
	p, err := netip.ParseAddrPort(remote)
	if err != nil {
		return ""
	}
	return p.Addr().Unmap().String()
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
	lastID   uint64
	links    map[*Link]bool
	ended    map[string]ending // by others, by token hash, for a short time
	failed   map[netip.Prefix]failures
	failures uint64 // since the start
	turns    map[netip.Prefix]*turn
}

// New returns an Authenticator with safe defaults.
func New(cfg func() *config.Node) *Authenticator {
	return &Authenticator{Config: cfg, FailDelay: time.Second, Now: time.Now, sessions: map[string]session{}, links: map[*Link]bool{}, ended: map[string]ending{}, failed: map[netip.Prefix]failures{}, turns: map[netip.Prefix]*turn{}}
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

// Verify checks a password that came from a remote address, with lockout. It
// returns what the login depends on, and whether this one has locked the
// source out.
func (a *Authenticator) Verify(remote string, what Attempt, password string) (c Credential, lockedOut bool, err error) {
	c, lockedOut, err = a.verify(remote, what, password)
	if errors.Is(err, ErrDenied) {
		time.Sleep(a.FailDelay) // without the locks, others must not wait for it
	}
	return c, lockedOut, err
}

func (a *Authenticator) verify(remote string, what Attempt, password string) (c Credential, lockedOut bool, err error) {
	// Only one of each source waits for its turn, so that nobody can fill the
	// queue for others.
	defer a.queue(remote)()
	a.login.Lock()
	defer a.login.Unlock()
	// Not before it is this one's turn: many may try at the same time.
	if err := a.Admit(remote); err != nil {
		return c, false, err
	}
	stored := a.user(what.User).Get("authentication").Str("encrypted-password")
	hash, err := parseHash(stored)
	if err != nil {
		hash = dummy
	}
	ok := hash.matches(password) && err == nil
	lockedOut = a.Record(remote, what, ok)
	if !ok {
		return c, lockedOut, ErrDenied
	}
	return Credential{password: stored}, false, nil
}

type turn struct {
	sync.Mutex
	users int
}

// queue waits until no other login of the same source is checked. The caller
// must call done.
func (a *Authenticator) queue(remote string) (done func()) {
	p, _ := SourceOf(remote)
	a.mu.Lock()
	t := a.turns[p]
	if t == nil {
		t = &turn{}
		a.turns[p] = t
	}
	t.users++
	a.mu.Unlock()
	t.Lock()
	return func() {
		t.Unlock()
		a.mu.Lock()
		defer a.mu.Unlock()
		if t.users--; t.users == 0 {
			delete(a.turns, p)
		}
	}
}

// TokenPrefix is what the names of API tokens begin with as users.
const TokenPrefix = "token:"

// Credential is what somebody has logged in with. A login ends when the
// configuration does not have it any more.
type Credential struct {
	password string // as it is stored
	key      string
}

// Valid tells whether a user can still log in with a credential.
func (a *Authenticator) Valid(name string, c Credential) bool { return c.validFor(a.user(name)) }

func (c Credential) validFor(user *config.Node) bool {
	login := user.Get("authentication")
	if c.key != "" {
		return slices.ContainsFunc(login.Strs("ssh-key"), func(s string) bool {
			k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s))
			return err == nil && subtle.ConstantTimeCompare(k.Marshal(), []byte(c.key)) == 1
		})
	}
	return c.password != "" && subtle.ConstantTimeCompare([]byte(login.Str("encrypted-password")), []byte(c.password)) == 1
}

// CheckKey validates a public key in the format of OpenSSH.
func CheckKey(s string) (string, error) {
	key, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil || len(options) > 0 || len(rest) > 0 {
		return "", errors.New(`not a public key, expected something like "ssh-ed25519 AAAA... name"`)
	}
	if err := strong(key); err != nil {
		return "", err
	}
	return strings.TrimSpace(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + " " + comment), nil
}

// CheckPrivateKey validates a private key as ssh-keygen writes it.
func CheckPrivateKey(s string) (string, error) {
	block, rest := pem.Decode([]byte(strings.TrimSpace(s) + "\n"))
	if block == nil || len(bytes.TrimSpace(rest)) > 0 {
		return "", errors.New("not a private key, which starts with -----BEGIN OPENSSH PRIVATE KEY-----")
	}
	text := pem.EncodeToMemory(block)
	key, err := ssh.ParsePrivateKey(text)
	var locked *ssh.PassphraseMissingError
	if errors.As(err, &locked) || block.Type == "ENCRYPTED PRIVATE KEY" {
		return "", errors.New("the private key has a passphrase, which nobody could enter when it is used")
	}
	if err != nil {
		return "", errors.New("the private key cannot be read: it is damaged or of an unknown kind")
	}
	if err := strong(key.PublicKey()); err != nil {
		return "", err
	}
	return string(text), nil
}

// strong refuses kinds of keys that do not protect enough.
func strong(key ssh.PublicKey) error {
	switch key.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
	case ssh.KeyAlgoRSA:
		if k, ok := key.(ssh.CryptoPublicKey).CryptoPublicKey().(*rsa.PublicKey); !ok || k.N.BitLen() < minRSA {
			return fmt.Errorf("RSA keys need at least %d bits; better use ed25519", minRSA)
		}
	default:
		return fmt.Errorf("keys of type %s are not supported", key.Type())
	}
	return nil
}

// KeyCredential is the credential of somebody who has a private key.
func KeyCredential(key ssh.PublicKey) Credential { return Credential{key: string(key.Marshal())} }

// Open opens a session for a user who has proven their identity.
func (a *Authenticator) Open(name string, c Credential, o Origin) (token string) {
	return a.OpenOver(nil, name, c, o)
}

// OpenOver is Open for a session over a connection that can have several. If somebody
// has ended the login meanwhile, the token is not valid.
func (a *Authenticator) OpenOver(l *Link, name string, c Credential, o Origin) (token string) {
	token = NewToken()
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.Now()
	var oldest, own string
	if l != nil && l.over {
		a.ended[HashToken(token)] = ending{l.by, now}
		return token
	}
	count := 0
	for k, s := range a.sessions {
		if now.After(s.expires) {
			a.drop(k)
			continue
		}
		if oldest == "" || s.expires.Before(a.sessions[oldest].expires) {
			oldest = k
		}
		if s.user == name {
			if count++; own == "" || s.expires.Before(a.sessions[own].expires) {
				own = k
			}
		}
	}
	switch {
	case count >= maxPerUser:
		a.drop(own)
	case len(a.sessions) >= maxSessions:
		a.drop(oldest)
	}
	a.lastID++
	a.sessions[HashToken(token)] = session{name, c, now.Add(sessionLife), o, now, now, a.lastID, l, make(chan struct{})}
	return token
}

// Logout ends a session.
func (a *Authenticator) Logout(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.drop(HashToken(token))
}

// Token identifies the owner of a session or API token. Rights are looked up
// every time, so changing or deleting a user takes effect at once. So does a
// new password, or the removal of the key that was used.
func (a *Authenticator) Token(token string) (Identity, error) {
	hash := HashToken(token)
	a.mu.Lock()
	if s, ok := a.sessions[hash]; ok {
		s.used = a.Now()
		a.sessions[hash] = s
	}
	a.mu.Unlock()
	return a.Look(token)
}

// Look is Token for requests that nobody made on purpose. They do not count as use.
func (a *Authenticator) Look(token string) (Identity, error) {
	hash := HashToken(token)
	a.mu.Lock()
	s, ok := a.sessions[hash]
	end, ended := a.ended[hash]
	a.mu.Unlock()
	if ended {
		return Identity{}, EndedError{end.by}
	}
	if ok && a.Now().Before(s.expires) {
		if a.Valid(s.user, s.credential) {
			return Identity{s.user, parseClass(a.user(s.user).Str("class"))}, nil
		}
		return Identity{}, ErrDenied
	}
	for _, t := range a.Config().Get("system", "services", "api").Entries("token") {
		if subtle.ConstantTimeCompare([]byte(t.Str("hash")), []byte(hash)) == 1 {
			return Identity{TokenPrefix + t.Key, parseClass(t.Str("class"))}, nil
		}
	}
	return Identity{}, ErrDenied
}
