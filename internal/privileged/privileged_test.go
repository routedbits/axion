package privileged

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/hardware"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/nat64"
	"github.com/routedbits/axion/internal/platform"
	"github.com/routedbits/axion/internal/speedtest"
)

// system records what it is asked for.
type system struct {
	calls   []string
	content string
	options api.UpgradeOptions
	err     error
	ended   chan struct{}
	silent  bool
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

func (s *system) StartNAT64(o nat64.Options) error {
	return s.call(fmt.Sprintf("translate %s for %d", o.Prefix, o.Clients))
}
func (s *system) StopNAT64() error { return s.call("do not translate") }
func (s *system) ForgetNAT64(idle time.Duration) (nat64.Status, error) {
	return nat64.Status{Clients: 7}, s.call("forget after " + idle.String())
}
func (s *system) NAT64Clients() ([]nat64.Client, error) {
	return []nat64.Client{{Address: netip.MustParseAddr("2001:db8::5"), Inside: netip.MustParseAddr("240.0.0.2"), Idle: 3}}, s.call("clients")
}

func TestNAT64(t *testing.T) {
	c, s := newClient(t)
	l, err1 := c.NAT64Clients()
	st, err2 := c.ForgetNAT64(time.Hour)
	if err := errors.Join(err1, err2, c.StartNAT64(nat64.Options{Prefix: nat64.WellKnown, Clients: 5}), c.StopNAT64()); err != nil {
		t.Fatal(err)
	}
	if len(l) != 1 || l[0].Address.String() != "2001:db8::5" || l[0].Inside.String() != "240.0.0.2" || l[0].Idle != 3 || st.Clients != 7 {
		t.Errorf("%+v, %+v", l, st)
	}
	if want := []string{"clients", "forget after 1h0m0s", "translate 64:ff9b::/96 for 5", "do not translate"}; !reflect.DeepEqual(s.calls, want) {
		t.Errorf("calls %q", s.calls)
	}
}

func (s *system) RunSpeedTest(ctx context.Context, o speedtest.Options, w io.Writer) error {
	_ = s.call(fmt.Sprintf("test %s in %s", o.Target, o.Instance))
	if s.err != nil {
		return s.err
	}
	if s.silent {
		_, err1 := io.WriteString(w, `{"event":"start"}`+"\n")
		_, err2 := w.Write(speedtest.Failure("does not answer"))
		return errors.Join(err1, err2)
	}
	if _, err := io.WriteString(w, "one\n"); err != nil {
		return err
	}
	if o.Duration == 60 {
		<-ctx.Done() // the daemon has gone away
		s.ended <- struct{}{}
		return nil
	}
	if o.Duration == 50 {
		return errors.New("broken")
	}
	_, err := io.WriteString(w, "two\n")
	return err
}

func TestSpeedTest(t *testing.T) {
	c, s := newClient(t)
	s.ended = make(chan struct{}, 1)
	o := speedtest.Options{Target: netip.MustParseAddr("2001:db8::1"), Instance: "red"}
	var b strings.Builder
	if err := c.RunSpeedTest(t.Context(), o, &b); err != nil || b.String() != "one\ntwo\n" || s.calls[0] != "test 2001:db8::1 in red" {
		t.Errorf("%q, %v, %v", b.String(), err, s.calls)
	}
	o.Duration = 50
	if err := c.RunSpeedTest(t.Context(), o, io.Discard); err == nil {
		t.Error("an incomplete answer looks like a complete one")
	}
	// What was written arrives at once, and nothing goes on without a reader.
	o.Duration = 60
	ctx, cancel := context.WithCancel(t.Context())
	r, w := io.Pipe()
	go func() { _ = c.RunSpeedTest(ctx, o, w) }()
	if _, err := io.ReadFull(r, make([]byte, 4)); err != nil {
		t.Error(err)
	}
	cancel()
	select {
	case <-s.ended:
	case <-time.After(5 * time.Second):
		t.Error("the test goes on")
	}
	s.err = speedtest.ErrBusy
	if err := c.RunSpeedTest(t.Context(), speedtest.Options{}, io.Discard); !errors.Is(err, speedtest.ErrBusy) {
		t.Errorf("%v", err)
	}
}

func (s *system) RunSpeedServer(_ context.Context, o speedtest.ServerOptions, w io.Writer) error {
	_, err := io.WriteString(w, "ready\n")
	return errors.Join(err, s.call(fmt.Sprintf("serve %d in %s", o.Port, o.Instance)))
}

func (s *system) AwaitSpeedServer() error { return s.call("await server") }

// TestSpeedServerIsGone: the firewall changes as soon as Hold returns, so the port must be
// free by then, also if another process runs the program.
func TestSpeedServerIsGone(t *testing.T) {
	if _, err := os.Stat("/usr/bin/iperf3"); err != nil || os.Geteuid() != 0 {
		t.Skip("needs iperf3 and root")
	}
	socket := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		_ = Serve(l, &platform.Root{Tester: &syscall.Credential{Uid: 65534, Gid: 65534}}, slog.New(slog.DiscardHandler))
	}()
	m := &platform.Machine{System: Dial(socket)}
	s := &speedtest.Server{Start: m.ServeSpeedTests, Log: slog.New(slog.DiscardHandler)}
	go s.Run(t.Context())
	const address = "127.0.0.1:15204"
	for range 10 {
		s.Configure(&speedtest.ServerOptions{Port: 15204})
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if c, err := net.Dial("tcp", address); err == nil {
				_ = c.Close()
				break
			}
			if time.Now().After(end) {
				t.Fatalf("does not start: %+v", s.Status())
			}
		}
		s.Hold(nil)
		if c, err := net.Dial("tcp", address); err == nil {
			_ = c.Close()
			t.Fatal("still there")
		}
	}
}

func TestSpeedServer(t *testing.T) {
	c, s := newClient(t)
	var b strings.Builder
	err := c.RunSpeedServer(t.Context(), speedtest.ServerOptions{Port: 5, Instance: "red"}, &b)
	if err != nil || b.String() != "ready\n" || s.calls[0] != "serve 5 in red" {
		t.Errorf("%q, %v, %v", b.String(), err, s.calls)
	}
	if err := c.AwaitSpeedServer(); err != nil || s.calls[1] != "await server" {
		t.Errorf("%v, %v", err, s.calls)
	}
}

// TestSpeedTestFailureArrives also after the beginning of an answer.
func TestSpeedTestFailureArrives(t *testing.T) {
	c, s := newClient(t)
	s.silent = true
	var all []speedtest.Result
	r, w := io.Pipe()
	go func() { _ = w.CloseWithError(c.RunSpeedTest(t.Context(), speedtest.Options{}, w)) }()
	err := speedtest.Read(r, speedtest.Options{}, func(r speedtest.Result) error { all = append(all, r); return nil })
	if err == nil || err.Error() != "does not answer" {
		t.Errorf("%+v, %v", all, err)
	}
}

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
