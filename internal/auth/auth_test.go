package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jvoss/axion/internal/config"
	"github.com/jvoss/axion/internal/schema"
	"github.com/jvoss/axion/internal/testutil"
)

func leaf(name string) *schema.Node {
	return &schema.Node{Name: name, Help: "h", Kind: schema.Leaf, Type: schema.Text}
}

func nodes() []*schema.Node {
	return []*schema.Node{{Name: "system", Help: "h", Children: []*schema.Node{
		{Name: "login", Help: "h", Children: []*schema.Node{{Name: "user", Help: "h", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
			leaf("class"), {Name: "authentication", Help: "h", Children: []*schema.Node{leaf("encrypted-password")}}}}}},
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

func TestLogin(t *testing.T) {
	a, _ := setup(t)
	token, id, err := a.Login("jo", "correct horse")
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
		if _, _, err := a.Login(c[0], c[1]); !errors.Is(err, ErrDenied) {
			t.Errorf("%v: %v", c, err)
		}
	}
}

func TestDeletedUserLosesSession(t *testing.T) {
	a, c := setup(t)
	token, _, err := a.Login("jo", "correct horse")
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

func TestSessionExpires(t *testing.T) {
	a, _ := setup(t)
	now := time.Unix(0, 0)
	a.Now = func() time.Time { return now }
	token, _, err := a.Login("jo", "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(sessionLife + 1)
	if _, err := a.Token(token); err == nil {
		t.Error("still valid")
	}
	if _, _, err = a.Login("jo", "correct horse"); err != nil || len(a.sessions) != 1 {
		t.Errorf("expired session was kept: %d, %v", len(a.sessions), err)
	}
}

func TestSessionsAreBounded(t *testing.T) {
	a, _ := setup(t)
	for i := range maxSessions {
		a.sessions[fmt.Sprint(i)] = session{"jo", time.Now().Add(time.Hour + time.Duration(i)*time.Second)}
	}
	if _, _, err := a.Login("jo", "correct horse"); err != nil || len(a.sessions) != maxSessions {
		t.Errorf("%d sessions, %v", len(a.sessions), err)
	}
	if _, ok := a.sessions["0"]; ok {
		t.Error("the oldest session was kept")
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
