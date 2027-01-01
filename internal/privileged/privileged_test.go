package privileged

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/hardware"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/platform"
)

// system records what it is asked for.
type system struct {
	calls   []string
	content string
	options api.UpgradeOptions
	err     error
}

var manifest = &image.Manifest{Version: "9.9", Size: 7}

func (s *system) call(c string) error { s.calls = append(s.calls, c); return s.err }

func (s *system) Slots() ([]image.Slot, error) {
	return []image.Slot{{Name: "a", Manifest: manifest, Running: true}}, s.call("slots")
}

func (s *system) Upgrade(r io.Reader, o api.UpgradeOptions) (*image.Manifest, error) {
	if s.err != nil {
		return nil, s.err // without having read it
	}
	b, err := io.ReadAll(r)
	s.content, s.options = string(b), o
	return manifest, err
}
func (s *system) BootSlot(n string) (*image.Manifest, error) { return manifest, s.call("boot " + n) }
func (s *system) RollbackSoftware() (*image.Manifest, error) { return manifest, s.call("rollback") }
func (s *system) Confirmed() (bool, error)                   { return true, s.call("confirmed") }
func (s *system) Confirm() error                             { return s.call("confirm") }
func (s *system) Install(_ context.Context, d string) (*image.Manifest, error) {
	return manifest, s.call("install " + d)
}
func (s *system) Reboot() error              { return s.call("reboot") }
func (s *system) PowerOff() error            { return s.call("poweroff") }
func (s *system) Freeze() (int, error)       { return 1, s.call("freeze") }
func (s *system) Thaw() (int, error)         { return 1, s.call("thaw") }
func (s *system) SetHostname(n string) error { return s.call("hostname " + n) }
func (s *system) SetSerialSpeed(b int) error { return s.call(fmt.Sprintf("serial %d", b)) }

func (s *system) StartDNS(n, i string, m int) error {
	return s.call(fmt.Sprintf("start %s in %s with %d", n, i, m))
}
func (s *system) Serials() (hardware.Serials, error) {
	return hardware.Serials{Machine: "S1"}, s.call("serials")
}
func (s *system) PrepareDNS(n string) error     { return s.call("prepare " + n) }
func (s *system) StopDNS(n string) error        { return s.call("stop " + n) }
func (s *system) RunningDNS() ([]string, error) { return []string{"ns"}, s.call("running") }

func newClient(t *testing.T) (*Client, *system) {
	t.Helper()
	s := &system{}
	socket := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() { _ = Serve(l, s, slog.New(slog.DiscardHandler)) }()
	return Dial(socket), s
}

func TestEverythingArrives(t *testing.T) {
	c, s := newClient(t)
	var got []*image.Manifest
	note := func(m *image.Manifest, err error) {
		t.Helper()
		if got = append(got, m); err != nil {
			t.Error(err)
		}
	}
	if l, err := c.Slots(); err != nil || len(l) != 1 || !l[0].Running || !reflect.DeepEqual(l[0].Manifest, manifest) {
		t.Errorf("%+v, %v", l, err)
	}
	note(c.BootSlot("b"))
	note(c.RollbackSoftware())
	note(c.Install(context.Background(), "vda"))
	if ok, err := c.Confirmed(); !ok || err != nil {
		t.Error(ok, err)
	}
	for _, f := range []func() (int, error){c.Freeze, c.Thaw} {
		if n, err := f(); n != 1 || err != nil {
			t.Error(n, err)
		}
	}
	for _, err := range []error{c.Confirm(), c.Reboot(), c.PowerOff(), c.SetHostname("r1"), c.SetSerialSpeed(9600), c.PrepareDNS("ns"), c.StartDNS("ns", "red", 64), c.StopDNS("ns")} {
		if err != nil {
			t.Error(err)
		}
	}
	if l, err := c.RunningDNS(); err != nil || !reflect.DeepEqual(l, []string{"ns"}) {
		t.Error(l, err)
	}
	if n, err := c.Serials(); err != nil || n.Machine != "S1" {
		t.Error(n, err)
	}
	if want := []string{"slots", "boot b", "rollback", "install vda", "confirmed", "freeze", "thaw", "confirm", "reboot", "poweroff", "hostname r1", "serial 9600", "prepare ns", "start ns in red with 64", "stop ns", "running", "serials"}; !reflect.DeepEqual(s.calls, want) {
		t.Errorf("calls %q", s.calls)
	}
	image := strings.Repeat("image", 1<<20)
	o := api.UpgradeOptions{SHA256: "beef", Stage: true}
	note(c.Upgrade(strings.NewReader(image), o))
	if s.content != image || s.options != o {
		t.Errorf("%d bytes with %+v", len(s.content), s.options)
	}
	for _, m := range got {
		if !reflect.DeepEqual(m, manifest) {
			t.Errorf("manifest %+v", m)
		}
	}
}

func TestErrors(t *testing.T) {
	c, s := newClient(t)
	for _, want := range []error{image.ErrNoSlot, image.ErrNotInstalled, platform.ErrContainer} {
		s.err = want
		if _, err := c.BootSlot("c"); !errors.Is(err, want) {
			t.Errorf("%v became %v", want, err)
		}
	}
	s.err = errors.New("signature is wrong")
	// Although most of the image has not been read.
	if _, err := c.Upgrade(strings.NewReader(strings.Repeat("x", 8<<20)), api.UpgradeOptions{}); err == nil || err.Error() != s.err.Error() {
		t.Errorf("err = %v", err)
	}
	s.err = nil
	// A download that breaks off is not an image.
	broken := errors.New("connection lost")
	if _, err := c.Upgrade(io.MultiReader(strings.NewReader("half"), failing{broken}), api.UpgradeOptions{}); !errors.Is(err, broken) {
		t.Errorf("err = %v", err)
	}
	if err := c.send("shell", strings.NewReader("{}"), nil); err == nil {
		t.Error("there is an operation that nobody has defined")
	}
	if err := Dial(filepath.Join(t.TempDir(), "none")).Reboot(); err == nil || strings.Contains(err.Error(), "http://") {
		t.Errorf("err = %v", err)
	}
}

type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }
