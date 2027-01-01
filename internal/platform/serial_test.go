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
	// Recovery has no configuration, but must stay readable.
	r.RecoveryBaud = BootBaud(testProc(t, "quiet console=tty0 console=ttyS0,19200 panic=10"))
	step(0, unix.B19200, "19200")
	step(9600, unix.B9600, "9600") // commit confirmed, which nobody confirms
	step(0, unix.B19200, "19200")
	r.RecoveryBaud = BootBaud(testProc(t, "console=ttyS0,7"))
	step(0, unix.B115200, "")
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

func testProc(t *testing.T, cmdline string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(cmdline+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// brokenEnv is a boot partition that cannot be read.
type brokenEnv struct{ image.EnvStore }

func (brokenEnv) Load() (image.Env, error) { return nil, errors.New("not a GRUB environment block") }

// TestBrokenBootPartition: it must not keep the router from being configured.
func TestBrokenBootPartition(t *testing.T) {
	for _, atStart := range []int{0, 9600} {
		_, r := machine(t)
		r.SlotSet.Env = brokenEnv{}
		for _, x := range []struct {
			baud  int
			fails bool
		}{{atStart, false}, {atStart, false}, {19200, true}, {19200, true}, {atStart, false}, {0, false}} {
			if err := r.SetSerialSpeed(x.baud); (err != nil) != x.fails {
				t.Errorf("started with %d: %d: %v", atStart, x.baud, err)
			}
		}
	}
}
