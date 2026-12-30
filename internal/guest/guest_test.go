package guest

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"github.com/routedbits/axion/internal/netif"
)

type machine struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (m *machine) call(s string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, s)
	return m.err
}

func (m *machine) seen() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.Join(m.calls, " ")
}

func write(t testing.TB, file, content string) {
	t.Helper()
	if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o755), os.WriteFile(file, []byte(content), 0o600)); err != nil {
		t.Fatal(err)
	}
}

func agent(t testing.TB) (*Agent, *machine) {
	dir, m := t.TempDir(), &machine{}
	write(t, filepath.Join(dir, "sys/class/virtio-ports/vport1p1/name"), "org.example.other\n")
	write(t, filepath.Join(dir, "sys/class/virtio-ports/vport1p2/name"), channel+"\n")
	write(t, filepath.Join(dir, "sys/class/dmi/id/sys_vendor"), "QEMU\n")
	write(t, filepath.Join(dir, "sys/class/dmi/id/product_name"), "Standard PC\n")
	write(t, filepath.Join(dir, "proc/cpuinfo"), "processor : 0\nflags : fpu hypervisor sse\n")
	write(t, filepath.Join(dir, "dev/none"), "")
	return &Agent{Sys: filepath.Join(dir, "sys"), Dev: filepath.Join(dir, "dev"), Proc: filepath.Join(dir, "proc"), Log: slog.New(slog.DiscardHandler), Machine: Machine{
		Identity: func() (Identity, error) { return Identity{"r1", "1.2.3", "7.3"}, nil },
		Links: func() ([]netif.Link, error) {
			return []netif.Link{
				{Name: "eth0", Kind: netif.Ethernet, MAC: "02:00:00:00:00:01", Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("2001:db8::1/64")}, Counters: netif.Counters{RxBytes: 7}},
				{Name: "vrf-red", Kind: netif.VRF},
			}, nil
		},
		Reboot: func() error { return m.call("reboot") }, PowerOff: func() error { return m.call("poweroff") },
		Freeze: func() (int, error) { return 1, m.call("freeze") }, Thaw: func() (int, error) { return 1, m.call("thaw") },
	}}, m
}

func TestRequests(t *testing.T) {
	a, m := agent(t)
	for _, c := range []struct{ request, answer string }{
		{`{"execute":"guest-ping"}`, `{"return":{}}`},
		{`{"execute":"guest-sync","arguments":{"id":1234567890123},"id":"x"}`, `{"id":"x","return":1234567890123}`},
		{`{"execute":"guest-sync-delimited","arguments":{"id":7}}`, "\xff" + `{"return":7}`},
		{`{"execute":"guest-get-host-name"}`, `{"return":{"host-name":"r1"}}`},
		{`{"execute":"guest-network-get-interfaces"}`, `{"return":[{"name":"eth0","hardware-address":"02:00:00:00:00:01","ip-addresses":[{"ip-address":"192.0.2.1","ip-address-type":"ipv4","prefix":24},{"ip-address":"2001:db8::1","ip-address-type":"ipv6","prefix":64}],"statistics":{"rx-bytes":7,"rx-dropped":0,"rx-errs":0,"rx-packets":0,"tx-bytes":0,"tx-dropped":0,"tx-errs":0,"tx-packets":0}}]}`},
		{`{"execute":"guest-get-timezone"}`, `{"return":{"offset":0,"zone":"UTC"}}`},
		{`{"execute":"guest-fsfreeze-status"}`, `{"return":"thawed"}`},
		{`{"execute":"guest-fsfreeze-freeze"}`, `{"return":1}`},
		{`{"execute":"guest-fsfreeze-status"}`, `{"return":"frozen"}`},
		{`{"execute":"guest-fsfreeze-thaw"}`, `{"return":1}`},
		{`{"execute":"guest-fsfreeze-status"}`, `{"return":"thawed"}`},
		{`{"execute":"guest-shutdown"}`, ""},
		{`{"execute":"guest-shutdown","arguments":{"mode":"reboot"}}`, ""},
		{`{"execute":"guest-shutdown","arguments":{"mode":"explode"}}`, `{"error":{"class":"GenericError","desc":"mode must be powerdown, halt or reboot"}}`},
		{`{"execute":"guest-exec","arguments":{"path":"/bin/sh"}}`, `{"error":{"class":"CommandNotFound","desc":"the command \"guest-exec\" is not available"}}`},
		{`{"execute":7}`, `{"error":{"class":"GenericError","desc":"this is not a request"}}`},
	} {
		if got := strings.TrimSuffix(string(a.handle([]byte(c.request))), "\n"); got != c.answer {
			t.Errorf("%s:\n got %s\nwant %s", c.request, got, c.answer)
		}
	}
	if got := m.seen(); got != "freeze thaw poweroff reboot" {
		t.Errorf("calls %q", got)
	}
	if got := string(a.handle([]byte(`{"execute":"guest-get-osinfo"}`))); !strings.Contains(got, `"pretty-name":"axion 1.2.3"`) {
		t.Error(got)
	}
	m.err = errors.New("no root")
	for _, r := range []string{"guest-shutdown", "guest-fsfreeze-freeze", "guest-fsfreeze-thaw"} {
		if got := string(a.handle(fmt.Appendf(nil, `{"execute":%q}`, r))); !strings.Contains(got, "no root") {
			t.Errorf("%s failed, the host is told %q", r, got)
		}
	}
}

// What takes over a machine must not exist, whatever the options are.
func TestNoTakeover(t *testing.T) {
	a, _ := agent(t)
	for _, r := range []string{"guest-exec", "guest-exec-status", "guest-file-open", "guest-file-read", "guest-file-write", "guest-set-user-password", "guest-ssh-add-authorized-keys", "guest-set-time"} {
		if got := string(a.handle(fmt.Appendf(nil, `{"execute":%q}`, r))); !strings.Contains(got, "CommandNotFound") {
			t.Errorf("%s: %s", r, got)
		}
	}
	for _, r := range a.Status().Requests {
		if !r.Refused || r.Count != 1 {
			t.Errorf("%+v", r)
		}
	}
}

func TestOptions(t *testing.T) {
	a, m := agent(t)
	a.Configure(Options{NoShutdown: true, NoAddresses: true, NoFreeze: true})
	for _, r := range []string{"guest-shutdown", "guest-network-get-interfaces", "guest-fsfreeze-freeze", "guest-fsfreeze-thaw"} {
		if got := string(a.handle(fmt.Appendf(nil, `{"execute":%q}`, r))); !strings.Contains(got, "CommandNotFound") {
			t.Errorf("%s: %s", r, got)
		}
	}
	if m.seen() != "" {
		t.Error("done nevertheless:", m.seen())
	}
	var info struct {
		Return struct {
			Commands []struct {
				Name    string
				Enabled bool
			} `json:"supported_commands"`
		}
	}
	if err := json.Unmarshal(a.handle([]byte(`{"execute":"guest-info"}`)), &info); err != nil {
		t.Fatal(err)
	}
	enabled := map[string]bool{}
	for _, c := range info.Return.Commands {
		enabled[c.Name] = c.Enabled
	}
	if !enabled["guest-ping"] || enabled["guest-shutdown"] || enabled["guest-network-get-interfaces"] {
		t.Errorf("the host is told %v", enabled)
	}
	if s := a.Status(); !s.Virtual || !s.Offered || !s.Enabled || s.Machine != "QEMU Standard PC" || s.Allowed != (Permissions{Identity: true}) {
		t.Errorf("%+v", s)
	}
	a.Configure(Options{Disabled: true})
	if s := a.Status(); s.Enabled || s.Allowed != (Permissions{}) {
		t.Errorf("disabled: %+v", s)
	}
	if s := (&Agent{Unavailable: "a container"}).Status(); s.Problem != "a container" || s.Offered {
		t.Errorf("container: %+v", s)
	}
}

// Names of the host's choice must not fill the memory or reach a terminal.
func TestUnknownNamesAreBounded(t *testing.T) {
	a, _ := agent(t)
	for i := range 1000 {
		a.handle(fmt.Appendf(nil, `{"execute":"\u001b[2J%d%s"}`, i, strings.Repeat("x", 500)))
	}
	l := a.Status().Requests
	if len(l) == 0 || len(l) > len(commands())+maxRefuse {
		t.Errorf("%d names", len(l))
	}
	for _, r := range l {
		if strings.Contains(r.Name, "\x1b") || len(r.Name) > 40 {
			t.Errorf("%q", r.Name)
		}
	}
}

func TestScanner(t *testing.T) {
	var s scanner
	var got []string
	for _, part := range []string{"noise\n{\"a\":", `{"b":"}\"{"}}{"c"`, ":1}\r\n", `{"lost":`, "\xff" + `{"d":2}`, "{" + strings.Repeat(" ", 2*maxRequest), `{"e":3}`} {
		for _, o := range s.add([]byte(part)) {
			got = append(got, string(o))
		}
	}
	if want := []string{`{"a":{"b":"}\"{"}}`, `{"c":1}`, `{"d":2}`, `{"e":3}`}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func FuzzHost(f *testing.F) {
	for name := range commands() {
		f.Add(fmt.Appendf(nil, "\xff"+`{"execute":%q,"arguments":{"id":1,"mode":"reboot"},"id":[]}`, name))
	}
	a, _ := agent(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		var s scanner
		for _, o := range s.add(b) {
			if answer := a.handle(o); answer != nil && !json.Valid(bytes.TrimPrefix(answer, []byte{0xff})) {
				t.Errorf("%q is answered with %q", o, answer)
			}
		}
	})
}

// host connects the agent to a terminal, whose other end is the hypervisor.
func host(t *testing.T, a *Agent) *os.File {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skip("no terminals here:", err)
	}
	t.Cleanup(func() { _ = master.Close() })
	c, err := master.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	err2 := c.Control(func(fd uintptr) {
		if err = unix.IoctlSetPointerInt(int(fd), unix.TIOCSPTLCK, 0); err == nil {
			n, err = unix.IoctlGetInt(int(fd), unix.TIOCGPTN)
		}
	})
	if err := errors.Join(err, err2); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("/dev/pts/%d", n)
	tty, err := os.OpenFile(name, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tty.Close() })
	if _, err := term.MakeRaw(int(tty.Fd())); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(name, filepath.Join(a.Dev, "vport1p2")); err != nil {
		t.Fatal(err)
	}
	return master
}

func TestChannel(t *testing.T) {
	a, _ := agent(t)
	h := host(t, a)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	ask := func(request, want string) {
		t.Helper()
		if _, err := io.WriteString(h, request); err != nil {
			t.Fatal(err)
		}
		_ = h.SetReadDeadline(time.Now().Add(10 * time.Second))
		b := make([]byte, len(want))
		if _, err := io.ReadFull(h, b); err != nil || string(b) != want {
			t.Fatalf("%s: %q, %v", request, b, err)
		}
	}
	ask("\xff"+`{"execute":"guest-sync-delimited","arguments":{"id":5}}`+"\n", "\xff{\"return\":5}\n")
	ask(`{"execute":"guest-ping"}`, "{\"return\":{}}\n")

	// Disabled, it does not even listen, until it is enabled again.
	a.Configure(Options{Disabled: true})
	time.Sleep(1500 * time.Millisecond)
	if _, err := io.WriteString(h, `{"execute":"guest-get-time"}`); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if s := a.Status(); len(s.Requests) != 2 {
		t.Errorf("answered although disabled: %+v", s.Requests)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("does not end")
	}
}

func TestNoChannel(t *testing.T) {
	a, _ := agent(t)
	if err := os.RemoveAll(a.Sys); err != nil {
		t.Fatal(err)
	}
	a.Run(context.Background()) // ends at once, on real hardware
	if s := a.Status(); s.Offered || s.Problem != "" {
		t.Errorf("%+v", s)
	}
}

func TestChannelThatCannotBeOpened(t *testing.T) {
	a, _ := agent(t)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	a.Run(ctx)
	if s := a.Status(); !strings.Contains(s.Problem, "vport1p2") {
		t.Errorf("%+v", s)
	}
}

func TestPowerButton(t *testing.T) {
	dir := t.TempDir()
	sys, dev := filepath.Join(dir, "sys"), filepath.Join(dir, "dev")
	write(t, filepath.Join(sys, "class/input/event0/device/name"), "AT Translated Set 2 keyboard\n")
	write(t, filepath.Join(sys, "class/input/event3/device/name"), "Power Button\n")
	l := Buttons(sys, dev)
	if want := []string{filepath.Join(dev, "input/event3")}; !slices.Equal(l, want) {
		t.Fatalf("%q", l)
	}
	var events []byte
	for _, e := range [][3]uint16{{1, 30, 1}, {1, keyPower, 1}, {0, 0, 0}, {1, keyPower, 0}, {4, keyPower, 1}} {
		b := make([]byte, eventSize)
		binary.LittleEndian.PutUint16(b[16:], e[0])
		binary.LittleEndian.PutUint16(b[18:], e[1])
		binary.LittleEndian.PutUint32(b[20:], uint32(e[2]))
		events = append(events, b...)
	}
	write(t, l[0], string(events))
	pressed := 0
	if err := WatchButton(context.Background(), l[0], slog.New(slog.DiscardHandler), func() error { pressed++; return errors.New("no root") }); err != nil || pressed != 1 {
		t.Errorf("pressed %d times, %v", pressed, err)
	}
	if err := WatchButton(context.Background(), filepath.Join(dev, "none2"), slog.New(slog.DiscardHandler), nil); err == nil {
		t.Error("no error without a device")
	}
}
