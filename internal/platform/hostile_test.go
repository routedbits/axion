package platform

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestMain is also the program of somebody who has taken over a DNS server: it hides its
// user, and stops everything that wants to end it.
func TestMain(m *testing.M) {
	if os.Getenv("AXION_HOSTILE") == "" {
		os.Exit(m.Run())
	}
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	for {
		_ = syscall.Kill(-1, syscall.SIGSTOP)
	}
}

func hostileRoot(t *testing.T) *Root {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	dir := t.TempDir()
	return &Root{Stop: func() {}, Servers: filepath.Join(dir, "dns"), Knots: []syscall.Credential{{Uid: 61001, Gid: 61001}}, Owner: &syscall.Credential{}}
}

func TestHostileProcess(t *testing.T) {
	m := hostileRoot(t)
	if err := m.PrepareDNS("a"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join("/tmp", "axion-hostile")
	if err := os.WriteFile(program, b, 0o755); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(program) }()
	c := exec.Command(program)
	c.Env = []string{"AXION_HOSTILE=1"}
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &m.Knots[0]}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _ = c.Wait(); close(ended) }()
	time.Sleep(200 * time.Millisecond)
	stopped := make(chan error, 1)
	go func() { stopped <- m.StopDNS("a") }()
	select {
	case err := <-stopped:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(8 * time.Second):
		t.Error("it prevents that it is stopped")
	}
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Error("it goes on")
		_ = c.Process.Kill()
	}
}

// TestDeepDirectories: what a server leaves behind must not need a file for each level.
func TestDeepDirectories(t *testing.T) {
	m := hostileRoot(t)
	if err := m.PrepareDNS("a"); err != nil {
		t.Fatal(err)
	}
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit) }()
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: 100, Max: limit.Max}); err != nil {
		t.Fatal(err)
	}
	at := filepath.Join(m.Servers, "a")
	for range 300 {
		at += "/x"
		if err := os.Mkdir(at, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(at+"/file", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.PrepareDNS("a"); err != nil {
		t.Error(err)
	}
	if l, err := os.ReadDir(filepath.Join(m.Servers, "a")); err != nil || len(l) > 0 {
		t.Error(l, err)
	}
	if err := m.StopDNS("a"); err != nil {
		t.Error(err)
	}
	l, err := os.ReadDir(filepath.Dir(m.Servers))
	if err != nil || len(l) > 0 {
		t.Errorf("left behind: %v, %v", l, err)
	}
}

// TestSharedProcesses: other containers may have processes with the same users.
func TestSharedProcesses(t *testing.T) {
	dir := t.TempDir()
	for pid, group := range map[string]string{"self": "0::/\n", "1": "0::/../../init.scope\n"} {
		if err := os.MkdirAll(filepath.Join(dir, pid), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, pid, "cgroup"), []byte(group), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := ownProcesses(dir); err == nil {
		t.Error("they are not noticed")
	}
}
