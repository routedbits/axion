package dhcp_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/dhcp"
)

// TestMain lets the test program be what the clients start.
func TestMain(m *testing.M) {
	if done, err := dhcp.Report(os.Args, os.Environ()); done {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// kernel remembers the leases it got.
type kernel struct {
	mu      sync.Mutex
	set     []dhcp.Lease
	dropped []dhcp.Lease
	old     []netip.Prefix
	fail    error
}

func (k *kernel) Dynamic(string) ([]netip.Prefix, error) { return k.old, nil }

func (k *kernel) SetLease(l dhcp.Lease) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.set = append(k.set, l)
	return k.fail
}

func (k *kernel) DropLease(l dhcp.Lease) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.dropped = append(k.dropped, l)
	return nil
}

type rig struct {
	*dhcp.Manager
	*kernel
	t       *testing.T
	changed chan struct{}
	args    chan string
	script  string // plays the client; $S reports an event
}

func newRig(t *testing.T) *rig {
	r := &rig{kernel: &kernel{}, t: t, changed: make(chan struct{}, 10), args: make(chan string, 100)}
	r.Manager = &dhcp.Manager{Net: r.kernel, Socket: filepath.Join(t.TempDir(), "s"), Log: slog.New(slog.DiscardHandler),
		Changed: func() { r.changed <- struct{}{} },
		Command: func(ctx context.Context, _ dhcp.Client, args ...string) *exec.Cmd {
			r.args <- strings.Join(args, " ")
			return exec.CommandContext(ctx, "sh", "-c", "S="+args[4]+"\n"+r.script)
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	t.Cleanup(func() {
		_ = r.Set(nil)
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	r.wait("socket", func() bool { _, err := os.Stat(r.Socket); return err == nil })
	return r
}

func (r *rig) wait(what string, f func() bool) {
	r.t.Helper()
	for range 500 {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.t.Fatalf("timeout: %s", what)
}

func TestLease(t *testing.T) {
	r := newRig(t)
	r.old = []netip.Prefix{netip.MustParsePrefix("2001:db8::9/64"), netip.MustParsePrefix("192.0.2.5/24")}
	r.script = `export interface=eth0
interface=eth0 $S deconfig
interface=eth0 $S leasefail
ip=192.0.2.5 mask=24 router="192.0.2.1 192.0.2.2" dns="192.0.2.53 junk 192.0.2.54" lease=600 serverid=192.0.2.1 $S bound
sleep 60`
	c := dhcp.Client{Interface: "eth0", Instance: "red"}
	if err := r.Set([]dhcp.Client{c}); err != nil {
		t.Fatal(err)
	}
	if args := <-r.args; !strings.Contains(args, "-i eth0") || !strings.Contains(args, "-r 192.0.2.5") {
		t.Errorf("arguments %q", args)
	}
	select {
	case <-r.changed:
	case <-time.After(5 * time.Second):
		t.Fatal("no lease")
	}
	l := r.Leases()
	if len(l) != 1 {
		t.Fatalf("leases %+v", l)
	}
	if left := time.Until(l[0].Expires); left < 590*time.Second || left > 600*time.Second {
		t.Errorf("expires in %v", left)
	}
	l[0].Expires = time.Time{}
	want := dhcp.Lease{Interface: "eth0", Instance: "red", Address: netip.MustParsePrefix("192.0.2.5/24"), Server: "192.0.2.1",
		Routes: []dhcp.Route{{Destination: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("192.0.2.1")}},
		DNS:    []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("192.0.2.54")}}
	if !reflect.DeepEqual(l[0], want) {
		t.Errorf("got  %+v\nwant %+v", l[0], want)
	}
	if got := fmt.Sprint(r.DNS("red"), r.DNS("")); got != "[192.0.2.53 192.0.2.54] []" {
		t.Errorf("name servers %s", got)
	}
	if err := r.Set([]dhcp.Client{c}); err != nil || len(r.args) != 0 {
		t.Error("the client was disturbed")
	}
	if err := r.Stop(func(name string) bool { return name == "eth1" }); err != nil || len(r.Leases()) != 1 {
		t.Error("the client of another interface was stopped")
	}
	if err := r.Stop(func(name string) bool { return name == "eth0" }); err != nil || len(r.dropped) != 1 || len(r.Leases()) != 0 {
		t.Errorf("not stopped: %v, %v", r.dropped, err)
	}
	if err := r.Set([]dhcp.Client{c}); err != nil {
		t.Fatal(err)
	}
	r.wait("another lease", func() bool { return len(r.Leases()) == 1 })
	if err := r.Set(nil); err != nil || len(r.dropped) != 2 || len(r.Leases()) != 0 {
		t.Errorf("not dropped: %v, %v", r.dropped, err)
	}
}

func TestLeaseChanges(t *testing.T) {
	r := newRig(t)
	r.script = `export interface=eth0 dns=192.0.2.53
ip=192.0.2.5 mask=24 $S bound
ip=192.0.2.5 mask=24 $S renew
ip=192.0.2.6 $S bound
sleep 60`
	if err := r.Set([]dhcp.Client{{Interface: "eth0"}}); err != nil {
		t.Fatal(err)
	}
	r.wait("new address", func() bool {
		l := r.Leases()
		return len(l) == 1 && l[0].Address == netip.MustParsePrefix("192.0.2.6/32")
	})
	if len(r.dropped) != 1 || r.dropped[0].Address.Addr() != netip.MustParseAddr("192.0.2.5") {
		t.Errorf("dropped %+v", r.dropped)
	}
	<-r.changed
	if len(r.changed) != 0 {
		t.Error("the name servers stayed the same")
	}
}

func TestIPv6Lease(t *testing.T) {
	r := newRig(t)
	r.script = `interface=eth0 ipv6=2001:db8::5 lease=600 dns=2001:db8::53 $S bound; sleep 60`
	if err := r.Set([]dhcp.Client{{Interface: "eth0", V6: true}, {Interface: "eth0"}}); err != nil {
		t.Fatal(err)
	}
	r.wait("lease", func() bool { return len(r.Leases()) == 1 })
	if l := r.Leases()[0]; l.Address != netip.MustParsePrefix("2001:db8::5/128") || len(l.Routes) != 0 {
		t.Errorf("lease %+v", l)
	}
}

func TestClientIsRestarted(t *testing.T) {
	defer dhcp.SetRetry(10 * time.Millisecond)()
	r := newRig(t)
	r.script = "exit 1"
	if err := r.Set([]dhcp.Client{{Interface: "eth0"}}); err != nil {
		t.Fatal(err)
	}
	r.wait("restarts", func() bool { return len(r.args) > 2 })
}

func TestUnusableLeases(t *testing.T) {
	for name, vars := range map[string]string{
		"no address": "ip=", "mask": "ip=192.0.2.5 mask=33", "loopback": "ip=127.0.0.1 mask=8", "lease time": "ip=192.0.2.5 lease=soon",
		"route": `ip=192.0.2.5 staticroutes="x 192.0.2.1"`,
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.script = "export interface=eth0\n" + vars + " $S bound\nip=192.0.2.7 $S bound\nsleep 60"
			if err := r.Set([]dhcp.Client{{Interface: "eth0"}}); err != nil {
				t.Fatal(err)
			}
			r.wait("the good one", func() bool { return len(r.Leases()) == 1 })
			if len(r.set) != 1 || r.set[0].Address.Addr() != netip.MustParseAddr("192.0.2.7") {
				t.Errorf("applied %+v", r.set)
			}
		})
	}
}

func TestClasslessRoutesReplaceTheRouter(t *testing.T) {
	r := newRig(t)
	r.script = `interface=eth0 ip=192.0.2.5 router=192.0.2.9 staticroutes="192.0.2.1/32 0.0.0.0 0.0.0.0/0 192.0.2.1" $S bound; sleep 60`
	if err := r.Set([]dhcp.Client{{Interface: "eth0"}}); err != nil {
		t.Fatal(err)
	}
	r.wait("lease", func() bool { return len(r.Leases()) == 1 })
	want := []dhcp.Route{{Destination: netip.MustParsePrefix("192.0.2.1/32")}, {Destination: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("192.0.2.1")}}
	if got := r.Leases()[0].Routes; !reflect.DeepEqual(got, want) {
		t.Errorf("routes %+v", got)
	}
}

func TestRefusedLeaseIsNotKept(t *testing.T) {
	r := newRig(t)
	r.fail = errors.New("kernel says no")
	r.script = `interface=eth0 ip=192.0.2.5 $S bound; sleep 60`
	if err := r.Set([]dhcp.Client{{Interface: "eth0"}}); err != nil {
		t.Fatal(err)
	}
	r.wait("attempt", func() bool { r.mu.Lock(); defer r.mu.Unlock(); return len(r.set) == 1 })
	if len(r.Leases()) != 0 {
		t.Error("a lease is shown that is not in use")
	}
}

func TestReport(t *testing.T) {
	if done, err := dhcp.Report([]string{"axion"}, []string{"PATH=/bin"}); done || err != nil {
		t.Error("nobody has asked for a report")
	}
	if done, err := dhcp.Report([]string{"axion"}, []string{"AXION_DHCP_SOCKET=/none"}); !done || err == nil {
		t.Error("the event is missing")
	}
	if done, err := dhcp.Report([]string{"axion", "bound"}, []string{"AXION_DHCP_SOCKET=/none"}); !done || err == nil {
		t.Error("nobody listens")
	}
}
