// Package apitest provides an API server over the real engine and features,
// with everything below them simulated.
package apitest

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/jvoss/axion/internal/api"
	"github.com/jvoss/axion/internal/auth"
	"github.com/jvoss/axion/internal/bird"
	"github.com/jvoss/axion/internal/engine"
	"github.com/jvoss/axion/internal/features/firewall"
	"github.com/jvoss/axion/internal/features/routing"
	"github.com/jvoss/axion/internal/features/system"
	"github.com/jvoss/axion/internal/image"
	"github.com/jvoss/axion/internal/netif"
)

// Machine simulates the system below the API and records what is asked of it.
type Machine struct {
	Calls    []string
	Upgraded string
	Query    bird.RouteQuery
	Addrs    []string
	Live     bool
}

var manifest = &image.Manifest{Version: "9.9", Built: time.Unix(0, 0).UTC()}

func (m *Machine) call(s string) error { m.Calls = append(m.Calls, s); return nil }

// Links implements api.Status.
func (*Machine) Links() ([]netif.Link, error) {
	return []netif.Link{
		{
			Name: "eth0", Kind: netif.Ethernet, Up: true, Carrier: true, MTU: 1500, MAC: "02:00:00:00:00:01", CarrierChanges: 3,
			Addresses:  []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")},
			LastChange: time.Now().Add(-90 * time.Second),
			Counters:   netif.Counters{RxPackets: 7, RxBytes: 4242, RxErrors: 5, RxCRC: 4, TxDropped: 9, Collisions: 11},
			Hardware: &netif.Hardware{
				Slot: "0000:00:03.0", Driver: "e1000", PermanentMAC: "52:54:00:00:00:01",
				LinkMode: netif.LinkMode{Speed: 1000, Duplex: "full", Autoneg: true},
			},
			Rates: &netif.Rates{Seconds: 30, RxBits: 1.5e9, TxBits: 12345, RxPackets: 250000, TxPackets: 12},
		},
		{Name: "dum0", Kind: netif.Dummy, MTU: 1500, Addresses: []netip.Prefix{}},
	}, nil
}

// Tunnels implements api.Status.
func (*Machine) Tunnels() ([]netif.TunnelStatus, error) {
	return []netif.TunnelStatus{{Name: "wg0", PublicKey: "PUB", ListenPort: 51820, Peers: []netif.PeerStatus{
		{PublicKey: "A", LastHandshake: time.Unix(0, 0).UTC(), RxBytes: 5}, {PublicKey: "B"}}}}, nil
}

// Sessions implements api.Routing.
func (*Machine) Sessions(context.Context) ([]*bird.Session, error) {
	return []*bird.Session{
		{Neighbor: "192.0.2.2", PeerAS: 65001, State: "Established", Families: []*bird.Family{{Name: "inet", Imported: 3, Filtered: 1, Exported: 2, Active: 3}}},
		{Neighbor: "192.0.2.3", PeerAS: 65002, State: "Active", LastError: "Connection refused"},
	}, nil
}

// Routes implements api.Routing.
func (m *Machine) Routes(_ context.Context, q bird.RouteQuery) ([]*bird.Route, bool, error) {
	m.Query = q
	if q.For == "bogus" {
		return nil, false, bird.ErrQuery
	}
	return []*bird.Route{
		{Prefix: "10.0.0.0/8", Active: true, Type: "unicast", Protocol: "BGP", Preference: 100, NextHops: []string{"192.0.2.2 on eth0"}, ASPath: "65001", Origin: "IGP"},
		{Prefix: "10.0.0.0/8", Type: "blackhole", Protocol: "static", Preference: 200},
	}, true, nil
}

// Info implements api.Platform.
func (m *Machine) Info() (api.Info, error) {
	slot := "a"
	if m.Live {
		slot = ""
	}
	return api.Info{Hostname: "r1", Version: "1.0", Slot: slot, Uptime: 61, MemoryTotal: 128 << 20, MemoryFree: 64 << 20}, nil
}

// Logs implements api.Platform.
func (*Machine) Logs(context.Context) (string, error) { return "one\nTWO\nthree\n", nil }

// Reboot implements api.Platform.
func (m *Machine) Reboot() error { return m.call("reboot") }

// PowerOff implements api.Platform.
func (m *Machine) PowerOff() error { return m.call("poweroff") }

// Disks implements api.Platform.
func (*Machine) Disks() ([]api.Disk, error) { return []api.Disk{{Name: "vda", Size: 1 << 30}}, nil }

// Install implements api.Platform.
func (m *Machine) Install(_ context.Context, disk string) (*image.Manifest, error) {
	if disk != "vda" {
		return nil, errors.New("no such disk")
	}
	return manifest, m.call("install " + disk)
}

// Slots implements api.Platform.
func (m *Machine) Slots() ([]image.Slot, error) {
	if m.Live {
		return []image.Slot{}, nil
	}
	return []image.Slot{{Name: "a", Manifest: manifest, Running: true, Default: true}, {Name: "b", Error: "not a system image", Next: true}}, nil
}

// Upgrade implements api.Platform.
func (m *Machine) Upgrade(r io.Reader) (*image.Manifest, error) {
	b, err := io.ReadAll(r)
	m.Upgraded = string(b)
	return manifest, err
}

// RollbackSoftware implements api.Platform.
func (m *Machine) RollbackSoftware() (*image.Manifest, error) {
	return manifest, m.call("software rollback")
}

// Counters implements api.Firewall.
func (*Machine) Counters(context.Context) ([]firewall.Counter, error) {
	return []firewall.Counter{{Filter: "F", Term: "T", Packets: 1, Bytes: 60}}, nil
}

// Check implements routing.Daemon.
func (*Machine) Check(context.Context, string) error { return nil }

// Configure implements routing.Daemon.
func (m *Machine) Configure(context.Context, string) error { return m.call("configure bird") }

// Listen implements system.Listener.
func (m *Machine) Listen(a []string) error { m.Addrs = a; return nil }

// SSH simulates the SSH server.
type SSH struct {
	Addrs   []string
	Options system.SSHOptions
}

// Listen implements system.Listener.
func (s *SSH) Listen(a []string) error { s.Addrs = a; return nil }

// Configure implements system.SSH.
func (s *SSH) Configure(o system.SSHOptions) { s.Options = o }

// New returns a server for a machine with an empty configuration.
func New(t testing.TB) (*api.Server, *Machine) {
	t.Helper()
	m := &Machine{}
	log := slog.New(slog.DiscardHandler)
	dir := t.TempDir()
	e, err := engine.New(engine.DirStore{Dir: filepath.Join(dir, "commits"), Keep: 50}, log,
		routing.Feature{Daemon: m},
		system.Feature{SetHostname: func(string) error { return nil }, ResolvConf: filepath.Join(dir, "resolv.conf"), API: m, SSH: &SSH{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Boot(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	m.Calls = nil
	a := auth.New(e.Running)
	a.FailDelay = 0
	return &api.Server{Engine: e, Auth: a, Status: m, Routing: m, Firewall: m, Platform: m, Log: log, Fingerprint: "f1f2"}, m
}
