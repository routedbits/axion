package image

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestReplaceKey: routers accept the next key before anything is signed with
// it, and the old one no longer once an image without it runs.
func TestReplaceKey(t *testing.T) {
	line := func(k ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(k) }
	next, nextPrivate, _ := ed25519.GenerateKey(nil)
	file := filepath.Join(t.TempDir(), "keys")
	trust := func(text string) Keys {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		k, err := ReadKeys(file)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	signed := func(key ed25519.PrivateKey) *bytes.Reader {
		t.Helper()
		var b bytes.Buffer
		if err := WriteBundle(&b, squash(5000, 1), "1", time.Now(), key); err != nil {
			t.Fatal(err)
		}
		return bytes.NewReader(b.Bytes())
	}
	both := trust("# comment\n" + line(pub) + "\n\n" + line(next) + " standby\n")
	for _, key := range []ed25519.PrivateKey{priv, nextPrivate} {
		if _, err := Verify(signed(key), both); err != nil {
			t.Error(err)
		}
	}
	if _, err := Verify(signed(priv), trust(line(next))); err == nil {
		t.Error("the replaced key is still accepted")
	}
	if _, err := Verify(signed(priv), nil); err == nil {
		t.Error("accepted without any key")
	}
}

func TestReadKeys(t *testing.T) {
	file := filepath.Join(t.TempDir(), "keys")
	if _, err := ReadKeys(file); err == nil {
		t.Error("no file")
	}
	good := base64.StdEncoding.EncodeToString(pub)
	for _, text := range []string{"", "# only a comment\n", "x\n", good[:20] + "\n", good + "\nx\n"} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if k, err := ReadKeys(file); err == nil {
			t.Errorf("%q: %v", text, k)
		}
	}
}
