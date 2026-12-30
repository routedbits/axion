package platform

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestCopiesStayPrivate(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(from, "acme/x"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"key", "acme/account.pem", "acme/x/y"} {
		if err := os.WriteFile(filepath.Join(from, f), []byte(f), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := copyPrivate(from, to); err != nil {
		t.Fatal(err)
	}
	n := 0
	err := filepath.WalkDir(to, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == to {
			return err
		}
		i, err := d.Info()
		if err == nil && i.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s has mode %v", path, i.Mode())
		}
		n++
		return err
	})
	if b, _ := os.ReadFile(filepath.Join(to, "acme/x/y")); err != nil || n != 5 || string(b) != "acme/x/y" {
		t.Errorf("%d entries, %q, %v", n, b, err)
	}
}
