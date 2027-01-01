package platform

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestDNSServersAreNarrow(t *testing.T) {
	m := &Root{Stop: func() {}, Servers: filepath.Join(t.TempDir(), "dns"), Knots: []syscall.Credential{{Uid: 65534, Gid: 65534}}, Owner: &syscall.Credential{}}
	for _, name := range []string{"", "../x", "a/b", "A", "a b", "averylongname"} {
		if m.PrepareDNS(name) == nil || m.StartDNS(name, "", 64) == nil || m.StopDNS(name) == nil {
			t.Errorf("%q is accepted", name)
		}
	}
	for _, memory := range []int{-1, 0, 15, 4097} {
		if m.StartDNS("a", "", memory) == nil {
			t.Errorf("%d MB are accepted", memory)
		}
	}
	if m.StartDNS("a", "../x", 64) == nil {
		t.Error("the name of an instance is not checked")
	}
	if m.StartDNS("a", "", 64) == nil {
		t.Error("started without its files")
	}
	m.Knots[0] = syscall.Credential{}
	if m.PrepareDNS("a") == nil {
		t.Error("it would run as root")
	}
	if os.Geteuid() != 0 {
		return
	}
	m.Knots[0] = syscall.Credential{Uid: 65534, Gid: 65534}
	if err := m.PrepareDNS("a"); err != nil {
		t.Fatal(err)
	}
	if err := m.StartDNS("a", "red", 64); !errors.Is(err, ErrNoBinding) {
		t.Error(err)
	}
	if m.PrepareDNS("b") == nil {
		t.Error("two servers have the same user")
	}
	if err := m.StopDNS("a"); err != nil {
		t.Error(err)
	}
	if err := m.PrepareDNS("b"); err != nil {
		t.Error(err)
	}
	if l, err := m.RunningDNS(); err != nil || len(l) != 0 {
		t.Error(l, err)
	}
}
