package platform

import (
	"errors"
	"syscall"
	"testing"
)

func TestDNSServersAreNarrow(t *testing.T) {
	m := &Root{Stop: func() {}, Servers: t.TempDir(), Knot: &syscall.Credential{Uid: 65534, Gid: 65534}}
	for _, name := range []string{"", "../x", "a/b", "A", "a b", "averylongname"} {
		if m.StartDNS(name, "", 64) == nil || m.StopDNS(name) == nil {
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
	if err := m.StartDNS("a", "red", 64); !errors.Is(err, ErrNoBinding) {
		t.Error(err)
	}
	m.Knot = &syscall.Credential{}
	if m.StartDNS("a", "", 64) == nil {
		t.Error("it would run as root")
	}
	if l, err := m.RunningDNS(); err != nil || len(l) != 0 {
		t.Error(l, err)
	}
}
