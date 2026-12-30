package daemon

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestGiveAwayStaysInside: whoever may write to the directory must not get
// files elsewhere.
func TestGiveAwayStaysInside(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root (make test)")
	}
	top := t.TempDir()
	dir, outside := filepath.Join(top, "config"), filepath.Join(top, "outside")
	for _, d := range []string{filepath.Join(dir, "commits"), outside} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(dir, "commits/1"), filepath.Join(dir, "keep"), filepath.Join(outside, "secret")} {
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, to := range map[string]string{"dir": outside, "file": filepath.Join(outside, "secret")} {
		if err := os.Symlink(to, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := giveAway(dir, 101, 101, func(n string) bool { return n == "keep" }); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]uint32{"config": 101, "config/commits/1": 101, "config/file": 101, "config/keep": 0, "outside": 0, "outside/secret": 0} {
		i, err := os.Lstat(filepath.Join(top, f))
		if err != nil {
			t.Fatal(err)
		}
		if got := i.Sys().(*syscall.Stat_t).Uid; got != want {
			t.Errorf("%s belongs to %d, want %d", f, got, want)
		}
	}
}
