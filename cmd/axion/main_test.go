package main

import (
	"testing"

	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"github.com/routedbits/axion/internal/testutil"
)

// TestRestore: the speed of a serial console may change while somebody uses it.
func TestRestore(t *testing.T) {
	_, tty := testutil.Terminal(t)
	fd := int(tty.Fd())
	get := func() *unix.Termios {
		t.Helper()
		s, err := unix.IoctlGetTermios(fd, unix.TCGETS)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	old := get()
	if _, err := term.MakeRaw(fd); err != nil {
		t.Fatal(err)
	}
	s := get()
	s.Cflag = s.Cflag&^unix.CBAUD | unix.B9600
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, s); err != nil {
		t.Fatal(err)
	}
	restore(fd, old)
	if s := get(); s.Cflag&unix.CBAUD != unix.B9600 || s.Lflag&unix.ICANON == 0 {
		t.Errorf("%+v", s)
	}
}
