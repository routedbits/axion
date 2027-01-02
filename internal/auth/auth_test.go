package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/testutil"
)

func leaf(name string) *schema.Node {
	return &schema.Node{Name: name, Help: "h", Kind: schema.Leaf, Type: schema.Text}
}

func nodes() []*schema.Node {
	return []*schema.Node{{Name: "system", Help: "h", Children: []*schema.Node{
		{Name: "login", Help: "h", Children: []*schema.Node{{Name: "user", Help: "h", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
			leaf("class"), {Name: "authentication", Help: "h", Children: []*schema.Node{leaf("encrypted-password"), {Name: "ssh-key", Help: "h", Kind: schema.LeafList, Type: schema.Text}}}}}}},
		{Name: "services", Help: "h", Children: []*schema.Node{{Name: "api", Help: "h", Children: []*schema.Node{
			{Name: "token", Help: "h", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{leaf("class"), leaf("hash")}}}}}},
	}}}
}

func setup(t *testing.T) (*Authenticator, **config.Node) {
	t.Helper()
	hash, err := HashPassword("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	c := testutil.Config(t, nodes(), fmt.Sprintf(`system {
  login { user jo { class super-user; authentication { encrypted-password %q; } } user nopw { class operator; } }
  services { api { token ci { class read-only; hash %s; } } } }`, hash, HashToken("axt_ci")))
	a := New(func() *config.Node { return c })
	a.FailDelay = 0
	return a, &c
}

func login(a *Authenticator, name, password string) (string, Identity, error) {
	token, id, _, err := a.Login(API, "", name, password)
	return token, id, err
}

func TestLogin(t *testing.T) {
	a, _ := setup(t)
	token, id, err := login(a, "jo", "correct horse")
	if err != nil || id != (Identity{"jo", SuperUser}) {
		t.Fatalf("%v, %v", id, err)
	}
	if got, err := a.Token(token); err != nil || got != id {
		t.Errorf("session: %v, %v", got, err)
	}
	a.Logout(token)
	if _, err := a.Token(token); !errors.Is(err, ErrDenied) {
		t.Errorf("after logout: %v", err)
	}
	for _, c := range [][2]string{{"jo", "wrong"}, {"jo", ""}, {"nopw", ""}, {"ghost", "correct horse"}} {
		if _, _, err := login(a, c[0], c[1]); !errors.Is(err, ErrDenied) {
			t.Errorf("%v: %v", c, err)
		}
	}
}

func TestDeletedUserLosesSession(t *testing.T) {
	a, c := setup(t)
	token, _, err := login(a, "jo", "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	*c = config.New((*c).Schema)
	if _, err := a.Token(token); err == nil {
		t.Error("session outlived the user")
	}
	if a.HasUsers() {
		t.Error("HasUsers")
	}
}

// Whoever has stolen a session loses it when the owner reacts.
func TestSessionEndsWithItsCredential(t *testing.T) {
	const ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGPKSUnyqMYPyoQ3ZZ0fYyCnYzSlcEHaVBQdcOB2aqNl"
	a, c := setup(t)
	set := func(op func([]string) error, path ...string) {
		t.Helper()
		if err := op(append([]string{"system", "login", "user", "jo", "authentication"}, path...)); err != nil {
			t.Fatal(err)
		}
	}
	password, _, err := login(a, "jo", "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	set((*c).Set, "ssh-key", ed+" laptop")
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(ed))
	if err != nil {
		t.Fatal(err)
	}
	withKey := a.Open("jo", KeyCredential(key), Origin{})
	check := func(what string, wantPassword, wantKey bool) {
		t.Helper()
		_, err1 := a.Token(password)
		_, err2 := a.Token(withKey)
		if (err1 == nil) != wantPassword || (err2 == nil) != wantKey {
			t.Errorf("%s: session of the password: %v, of the key: %v", what, err1, err2)
		}
	}
	check("another key", true, true)
	hash, err := HashPassword("something else")
	if err != nil {
		t.Fatal(err)
	}
	set((*c).Set, "encrypted-password", hash)
	check("another password", false, true)
	set((*c).Delete, "ssh-key")
	check("without the key", false, false)
	if a.Valid("jo", Credential{}) || a.Valid("nopw", Credential{}) {
		t.Error("nothing is a valid credential")
	}
}

func TestSessionExpires(t *testing.T) {
	a, _ := setup(t)
	now := time.Unix(0, 0)
	a.Now = func() time.Time { return now }
	token, _, err := login(a, "jo", "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(sessionLife + 1)
	if _, err := a.Token(token); err == nil {
		t.Error("still valid")
	}
	if _, _, err = login(a, "jo", "correct horse"); err != nil || len(a.sessions) != 1 {
		t.Errorf("expired session was kept: %d, %v", len(a.sessions), err)
	}
}

func TestSessionsAreBounded(t *testing.T) {
	a, _ := setup(t)
	for i := range maxSessions {
		a.sessions[fmt.Sprint(i)] = session{user: "jo", gone: make(chan struct{}), expires: time.Now().Add(time.Hour + time.Duration(i)*time.Second)}
	}
	if _, _, err := login(a, "jo", "correct horse"); err != nil || len(a.sessions) != maxSessions {
		t.Errorf("%d sessions, %v", len(a.sessions), err)
	}
	if _, ok := a.sessions["0"]; ok {
		t.Error("the oldest session was kept")
	}

	// A user who opens many ends only the own ones.
	clear(a.sessions)
	admin := a.Open("admin", Credential{}, Origin{})
	first := a.Open("jo", Credential{}, Origin{})
	for range maxSessions {
		a.Open("jo", Credential{}, Origin{})
	}
	if _, ok := a.sessions[HashToken(admin)]; !ok {
		t.Error("somebody else lost a session")
	}
	if _, ok := a.sessions[HashToken(first)]; ok || len(a.sessions) != maxPerUser+1 {
		t.Errorf("%d sessions", len(a.sessions))
	}
}

func TestLogins(t *testing.T) {
	a, c := setup(t)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a.Now = func() time.Time { return now }
	first, _, _, err := a.Login(Console, "@", "jo", "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	second, _, _, err := a.Login(API, "[::ffff:192.0.2.9]:4711", "jo", "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	opened := now
	now = now.Add(time.Minute)
	if _, err := a.Token(second); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Look(first); err != nil { // does not count as use
		t.Fatal(err)
	}
	want := []Login{
		{ID: 1, User: "jo", Class: "super-user", Origin: Origin{Service: Console}, Since: opened.Add(-time.Minute), LastUsed: opened.Add(-time.Minute), Own: true},
		{ID: 2, User: "jo", Class: "super-user", Origin: Origin{Service: API, From: "192.0.2.9"}, Since: opened, LastUsed: now},
	}
	if got := a.Logins(first); !slices.Equal(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	a.Logout(first)
	if got := a.Logins(second); len(got) != 1 || !got[0].Own {
		t.Errorf("after a logout: %+v", got)
	}
	*c = testutil.Config(t, nodes(), "")
	if got := a.Logins(""); len(got) != 0 {
		t.Errorf("a user who was deleted: %+v", got)
	}
}

func TestAPIToken(t *testing.T) {
	a, _ := setup(t)
	if id, err := a.Token("axt_ci"); err != nil || id != (Identity{"token:ci", ReadOnly}) {
		t.Errorf("%v, %v", id, err)
	}
	for _, bad := range []string{"", "axt_other", HashToken("axt_ci")} {
		if _, err := a.Token(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if x, y := NewToken(), NewToken(); x == y || len(x) < 40 {
		t.Errorf("weak tokens %s %s", x, y)
	}
}

func TestHashes(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Error("short password accepted")
	}
	h, _ := HashPassword("long enough")
	if _, err := CheckHash(h); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"", "plain", "$pbkdf2-sha256$x$AA$AA", "$pbkdf2-sha256$1$AA$AA", "$pbkdf2-sha256$5000$AA$AA", "$pbkdf2-sha256$5000$!$" + strings.Repeat("A", 43)} {
		if _, err := CheckHash(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestClassNames(t *testing.T) {
	for _, n := range ClassNames() {
		if parseClass(n).String() != n || parseClass(n) == None {
			t.Error(n)
		}
	}
	if parseClass("root") != None {
		t.Error("unknown class has rights")
	}
}

func TestCheckKey(t *testing.T) {
	const ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGPKSUnyqMYPyoQ3ZZ0fYyCnYzSlcEHaVBQdcOB2aqNl"
	weak, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := ssh.NewPublicKey(&weak.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{ed + "  jo@home ": ed + " jo@home", ed: ed} {
		if got, err := CheckKey(in); err != nil || got != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	for in, want := range map[string]string{
		"hunter2": "not a public key", "command=\"x\" " + ed: "not a public key", ed + "\n" + ed: "not a public key",
		string(ssh.MarshalAuthorizedKey(rsaKey)): "at least 3072 bits",
	} {
		if _, err := CheckKey(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v", in, err)
		}
	}
}

func TestCheckPrivateKey(t *testing.T) {
	good, public := testutil.SSHKey(t, "")
	for _, in := range []string{good, "\n" + strings.TrimSpace(good) + "  ", strings.ReplaceAll(good, "\n", "\r\n")} {
		if got, err := CheckPrivateKey(in); err != nil || got != good {
			t.Errorf("%q: %v", got, err)
		}
	}
	locked, _ := testutil.SSHKey(t, "hunter2")
	weak, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(weak, "")
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{
		"": "not a private key", public: "not a private key", good + good: "not a private key", locked: "has a passphrase",
		"-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----": "has a passphrase",
		string(pem.EncodeToMemory(block)):                                                  "at least 3072 bits", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----": "damaged",
	} {
		if _, err := CheckPrivateKey(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.60q: err = %v", in, err)
		}
	}
}
