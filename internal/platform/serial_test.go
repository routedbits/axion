package platform

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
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
	type step struct {
		baud  int
		fails bool
	}
	for name, steps := range map[string][]step{
		"default":    {{0, false}, {0, false}, {19200, true}, {0, false}, {19200, true}, {0, false}},
		"configured": {{9600, false}, {9600, false}, {19200, true}, {9600, true}, {9600, false}, {0, false}},
	} {
		m, r := machine(t)
		r.SlotSet.Env = brokenEnv{}
		var log strings.Builder
		m.Log = slog.New(slog.NewTextHandler(&log, nil))
		for i, x := range steps {
			if err := m.SetSerialSpeed(x.baud); (err != nil) != x.fails {
				t.Errorf("%s, step %d: %v", name, i, err)
			}
		}
		if n := strings.Count(log.String(), "not a GRUB environment block"); n != 1 {
			t.Errorf("%s: %d messages", name, n)
		}
	}
	// It breaks while the commit waits for its confirmation.
	m, r := machine(t)
	good := keptEnv{image.Env{}}
	r.SlotSet.Env = good
	if err := errors.Join(m.SetSerialSpeed(9600), m.SetSerialSpeed(19200)); err != nil {
		t.Fatal(err)
	}
	r.SlotSet.Env = brokenEnv{}
	_ = m.SetSerialSpeed(9600)
	if err := m.SetSerialSpeed(9600); err != nil {
		t.Errorf("other commits fail: %v", err)
	}
}
