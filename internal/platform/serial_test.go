package platform

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/testutil"
)

type keptEnv struct{ image.Env }

func (k keptEnv) Load() (image.Env, error) { return k.Env, nil }
func (k keptEnv) Save(e image.Env) error   { k.Env["axion_serial"] = e["axion_serial"]; return nil }

func TestSerialSpeed(t *testing.T) {
	_, r := machine(t)
	env := keptEnv{image.Env{}}
	r.SlotSet.Env = env
	_, tty := testutil.Terminal(t)
	kind := filepath.Join(r.Sys, "class/tty/ttyS0/type")
	for _, err := range []error{os.MkdirAll(filepath.Dir(kind), 0o700), os.WriteFile(kind, []byte("4\n"), 0o600), os.Symlink(tty.Name(), filepath.Join(r.Dev, "ttyS0"))} {
		if err != nil {
			t.Fatal(err)
		}
	}
	step := func(baud int, bits uint32, remembered string) {
		t.Helper()
		if err := r.SetSerialSpeed(baud); err != nil {
			t.Error(err)
		}
		s, err := unix.IoctlGetTermios(int(tty.Fd()), unix.TCGETS)
		if err != nil || s.Cflag&unix.CBAUD != bits || env.Env["axion_serial"] != remembered {
			t.Errorf("%d: speed %o, %v, for the next start %q", baud, s.Cflag&unix.CBAUD, err, env.Env["axion_serial"])
		}
	}
	step(9600, unix.B9600, "9600")
	step(0, unix.B115200, "")
	step(19200, unix.B19200, "19200")
	r.Recovery = true // without the configuration: stay readable
	step(0, unix.B19200, "19200")
	r.Recovery = false
	if err := r.SetSerialSpeed(1234); err == nil {
		t.Error("no error")
	}
	// Linux has the device without a port as well.
	if err := errors.Join(os.WriteFile(kind, []byte("0\n"), 0o600), r.SetSerialSpeed(57600)); err != nil {
		t.Error(err)
	}
	c := &Root{Stop: func() {}}
	if err := c.SetSerialSpeed(0); err != nil {
		t.Error(err)
	}
	if err := c.SetSerialSpeed(9600); !errors.Is(err, ErrContainer) {
		t.Errorf("%v", err)
	}
}
