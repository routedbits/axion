// Package apitest provides an API server over the real engine and features,
// with everything below them simulated.
package apitest

import (
	"context"
	"errors"
	"fmt"
	"github.com/routedbits/axion/internal/clock"
	"github.com/routedbits/axion/internal/cpu"
	"github.com/routedbits/axion/internal/features/nat"
	nat64feature "github.com/routedbits/axion/internal/features/nat64"
	"github.com/routedbits/axion/internal/hardware"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/memguard"
	"github.com/routedbits/axion/internal/packages"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/backup"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/certs"
	"github.com/routedbits/axion/internal/collector"
	"github.com/routedbits/axion/internal/dhcp"
	"github.com/routedbits/axion/internal/dhcprelay"
	"github.com/routedbits/axion/internal/dns"
	"github.com/routedbits/axion/internal/dyndns"
	"github.com/routedbits/axion/internal/engine"
	backupfeature "github.com/routedbits/axion/internal/features/backup"
	"github.com/routedbits/axion/internal/features/firewall"
	"github.com/routedbits/axion/internal/features/routing"
	"github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/gateway"
	"github.com/routedbits/axion/internal/guest"
	"github.com/routedbits/axion/internal/health"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/lldp"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/nat64"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/probe"
	"github.com/routedbits/axion/internal/relay"
	"github.com/routedbits/axion/internal/sflow"
	"github.com/routedbits/axion/internal/speedtest"
	"github.com/routedbits/axion/internal/vrrp"
)

// Machine simulates the system below the API and records what is asked of it.
type Machine struct {
	// Names are what DNS knows, with a dot at the end.
	Names          map[string][]string
	Calls          []string
	Upgraded       string
	UpgradeOptions api.UpgradeOptions
	Query          bird.RouteQuery
	Addrs          []string
	mu             sync.Mutex
	Live           bool
	Probed         probe.Options
	Tested         speedtest.Options
	Log            *logs.Buffer
	Files          map[string]string // by URL
}

var manifest = &image.Manifest{Version: "9.9", Built: time.Unix(0, 0).UTC(), FileSHA256: "c0ffee"}

func (m *Machine) call(s string) error { m.Calls = append(m.Calls, s); return nil }

func (m *Machine) download(_ context.Context, address, sum string, limit int64) ([]byte, error) {
	s, ok := m.Files[address+sum]
	if !ok || int64(len(s)) > limit {
		return nil, errors.New("404 Not Found")
	}
	return []byte(s), nil
}

// Links implements api.Status.
func (*Machine) Links() ([]netif.Link, error) {
	return []netif.Link{
		{
			Name: "eth0", Kind: netif.Ethernet, Up: true, Carrier: true, MTU: 1500, MAC: "02:00:00:00:00:01", CarrierChanges: 3,
			Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("198.51.100.7/24"), netip.MustParsePrefix("fe80::1/64")},
			Dynamic:   []netip.Prefix{netip.MustParsePrefix("198.51.100.7/24")},
			Shaping: &netif.Shaping{Rate: 5e8, Dropped: 3, Classes: []netif.ShapingClass{
				{Name: "background"}, {Name: "normal", Packets: 1234567, Bytes: 987654321, Dropped: 3, Queued: 3000, Delay: 4200 * time.Microsecond},
				{Name: "video"}, {Name: "voice", Packets: 812, Bytes: 162400, Delay: 90 * time.Microsecond},
			}},
			LastChange: time.Now().Add(-90 * time.Second),
			Counters:   netif.Counters{RxPackets: 7, RxBytes: 4242, RxErrors: 5, RxCRC: 4, TxDropped: 9, Collisions: 11},
			Hardware: &netif.Hardware{
				Slot: "0000:00:03.0", Driver: "e1000", PermanentMAC: "52:54:00:00:00:01",
				LinkMode: netif.LinkMode{Speed: 1000, Duplex: "full", Autoneg: true},
			},
			Rates: &netif.Rates{Seconds: 30, RxBits: 1.5e9, TxBits: 12345, RxPackets: 250000, TxPackets: 12},
		},
		{Name: "eth0.200", Kind: netif.VLAN, MTU: 1500, Addresses: []netip.Prefix{},
			Shaping: &netif.Shaping{Rate: 95e6, Dropped: 312, Classes: []netif.ShapingClass{
				{Name: "other", Guaranteed: 95e4, Maximum: 95e6, Packets: 456789, Bytes: 327680000},
				{Name: "server", Guaranteed: 3e7, Maximum: 95e6, Packets: 1234567, Bytes: 1610612736, Dropped: 312, Queued: 3000},
				{Name: "control", Guaranteed: 475e4, Maximum: 2375e4, Packets: 8112, Bytes: 831898},
			}},
			VLAN: &netif.VLANTag{Parent: "eth0", ID: 100, Protocol: netif.Dot1Q, Outer: &netif.OuterTag{ID: 200, Protocol: netif.Dot1AD}}},
		{Name: "l2tp1", Kind: netif.L2TP, MTU: 1438, Addresses: []netip.Prefix{}, L2TP: &netif.L2TPSession{
			L2TPTunnel: netif.L2TPTunnel{Encapsulation: netif.OverUDP, Local: netip.MustParseAddr("192.0.2.1"), Remote: netip.MustParseAddr("198.51.100.1"), LocalPort: 1701, RemotePort: 1702, Instance: "red", ID: 10, RemoteID: 20},
			SessionID:  100, RemoteSessionID: 200, Cookie: "00112233", RemoteCookie: "44556677"}},
		{Name: "bridge1", Kind: netif.Bridge, Up: true, Carrier: true, MTU: 1500, Addresses: []netip.Prefix{}},
		{Name: "eth5", Kind: netif.Ethernet, Up: true, Carrier: true, MTU: 1500, Addresses: []netip.Prefix{}, Port: &netif.Port{Bridge: "bridge1"}},
		{Name: "vxlan10", Up: true, Carrier: true, Port: &netif.Port{Bridge: "bridge1", Isolated: true, Forwarding: true}, Kind: netif.VXLAN, MTU: 1450, Addresses: []netip.Prefix{}, VXLAN: &netif.VXLANSegment{VNI: 10010, Local: netip.MustParseAddr("192.0.2.1"), Port: 4789, Instance: "red"},
			Remotes: []netip.Addr{netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("203.0.113.1")}},
		{Name: "dum0", Kind: netif.Dummy, MTU: 1500, Addresses: []netip.Prefix{}},
		{
			Name: "bond0", Kind: netif.Bond, Up: true, Carrier: true, MTU: 1500, Addresses: []netip.Prefix{},
			Bond: &netif.BondState{Bonding: netif.Bonding{LACP: true, Fast: true}, Minimum: 1, Partner: "02:00:5e:00:53:01"},
		},
		{Name: "eth2", Kind: netif.Ethernet, Up: true, Carrier: true, MTU: 1500, Addresses: []netip.Prefix{}, Member: &netif.Member{Bond: "bond0", Active: true, Answered: true}},
		{Name: "eth3", Kind: netif.Ethernet, MTU: 1500, Addresses: []netip.Prefix{}, Member: &netif.Member{Bond: "bond0", Failures: 2}},
		{Name: "eth4", Kind: netif.Ethernet, Up: true, Carrier: true, MTU: 1500, Addresses: []netip.Prefix{}, Member: &netif.Member{Bond: "bond0"}},
	}, nil
}

// Tunnels implements api.Status.
func (*Machine) Tunnels() ([]netif.TunnelStatus, error) {
	return []netif.TunnelStatus{{Name: "wg0", PublicKey: "PUB", ListenPort: 51820, Peers: []netif.PeerStatus{
		{PublicKey: "A", LastHandshake: time.Now().Add(-2 * time.Hour).UTC(), RxBytes: 5}, {PublicKey: "B"}}},
		{Name: "wg1", PublicKey: "PUB1", ListenPort: 51821, Peers: []netif.PeerStatus{}, Instance: "red",
			Sources: []netif.TunnelSource{{Address: netip.MustParseAddr("192.0.2.1")}, {Address: netip.MustParseAddr("2001:db8::9"), Missing: true}}},
	}, nil
}

// Sessions implements api.Routing.
func (*Machine) Sessions(context.Context) ([]*bird.Session, error) {
	return []*bird.Session{
		{Neighbor: "192.0.2.2", PeerAS: 65001, State: "Established", Families: []*bird.Family{{Name: "inet", Imported: 3, Filtered: 1, Kept: true, Exported: 2, Active: 3, ImportState: "UP",
			Limits: []*bird.Limit{{Name: "import", Routes: 1000, Action: "restart", Hit: true}}, Changes: []*bird.Changes{{Name: "import updates", Received: 9, Filtered: 1, Accepted: 8}}}},
			LocalCapabilities: []*bird.Capability{{Name: "Route refresh"}, {Name: "Extended message"}}, Capabilities: []*bird.Capability{{Name: "Route refresh"}, {Name: "Hostname", Details: []string{"r2"}}}},
		{Neighbor: "192.0.2.3", PeerAS: 65002, State: "Active", LastError: "Connection refused"},
	}, nil
}

// Places implements collector.Sources: the groups of the neighbors.
func Places() func(*bird.Session) routing.Place {
	return func(s *bird.Session) routing.Place {
		return map[string]routing.Place{"192.0.2.2": {Group: "transit"}, "192.0.2.3": {Group: "peers"}}[s.Neighbor]
	}
}

// Routes implements api.Routing.
func (m *Machine) Routes(_ context.Context, q bird.RouteQuery) (bird.Page, error) {
	m.mu.Lock()
	m.Query = q
	m.mu.Unlock()
	if q.View == bird.Filtered {
		return bird.Page{Routes: []*bird.Route{}}, nil
	}
	if a, err := netip.ParseAddr(q.For); err == nil && a.Is6() {
		if !netip.MustParsePrefix("2001:db8::/32").Contains(a) {
			return bird.Page{Routes: []*bird.Route{}}, nil
		}
		return bird.Page{Total: 1, Routes: []*bird.Route{{Prefix: "2001:db8::/32", Active: true, Type: "unicast", Protocol: "BGP", Preference: 100, NextHops: []string{"fe80::1 on eth0"}, ASPath: "65001", Origin: "IGP"}}}, nil
	}
	if q.For == "bogus" {
		return bird.Page{}, bird.ErrQuery
	}
	if q.After == "10.0.0.0/8" { // the last page
		return bird.Page{Total: 3, Routes: []*bird.Route{{Prefix: "11.0.0.0/8", Active: true, Type: "discard", Protocol: "static", Preference: 200}}}, nil
	}
	return bird.Page{Total: 3, Truncated: true, Routes: []*bird.Route{
		{Prefix: "10.0.0.0/8", Active: true, Type: "unicast", Protocol: "BGP", Preference: 100, NextHops: []string{"192.0.2.2 on eth0"}, ASPath: "65001", Origin: "IGP",
			From: "192.0.2.2", BGPNextHop: "192.0.2.2", Communities: "65535:65281 65001:1:2", ExtendedCommunities: "rt:65001:5", AtomicAggregate: true, RPKI: "valid"},
		{Prefix: "10.0.0.0/8", Type: "discard", Protocol: "static", Preference: 50, InactiveReason: bird.ByPreference},
	}}, nil
}

// Info implements api.Platform.
func (m *Machine) Info() (api.Info, error) {
	slot := "a"
	if m.Live {
		slot = ""
	}
	return api.Info{Machine: hardware.Identity{Manufacturer: "ACME", Model: "Router 9", Firmware: "1.2"}, Hostname: "r1", Domain: "example.net", Version: "1.0", Slot: slot, Uptime: 61, MemoryTotal: 128 << 20, MemoryFree: 64 << 20, CPUs: 2, CPUPercent: 42, Load: 0.5,
		SwapTotal: 100 << 20, SwapFree: 75 << 20, Connections: 12, ConnectionsMax: 1000}, nil
}

// Hardware implements api.Platform.
func (m *Machine) Hardware(serials bool) (hardware.Hardware, error) {
	off := false
	h := hardware.Hardware{
		Machine: hardware.Part{Manufacturer: "ACME", Model: "Router 9", Version: "v2"}, Board: hardware.Part{Model: "B1"},
		Firmware:  hardware.Firmware{Vendor: "coreboot", Version: "1.2", Date: "04/15/2026", Boot: "UEFI", SecureBoot: &off},
		Processor: hardware.Processor{Model: "ACME CPU", Sockets: 1, Cores: 2, Threads: 4, Microcode: "0x17", AES: true},
		Memory:    128 << 20,
		Cards:     []hardware.Card{{Interface: "eth0", Address: "0000:01:00.0", ID: "8086:15f3", Driver: "igc"}},
	}
	if serials {
		h.Add(hardware.Serials{Machine: "S1"})
	}
	return h, nil
}

// Fetch implements api.Platform.
func (m *Machine) Fetch(_ context.Context, url string, o api.UpgradeOptions) (*image.Manifest, error) {
	return manifest, m.call(strings.TrimSpace("fetch " + url + " " + o.SHA256 + map[bool]string{true: " staged"}[o.Stage]))
}

// SpeedTest implements api.Platform. It simulates a test of two seconds.
func (m *Machine) SpeedTest(_ context.Context, o speedtest.Options, emit func(speedtest.Result) error) error {
	m.Tested = o
	if o.Target == Slow {
		return speedtest.ErrBusy
	}
	again, lost, jitter := int64(3), int64(5), 0.25
	for n := 1; n <= 3; n++ {
		r := speedtest.Result{Start: float64(n - 1), End: float64(n), Summary: n == 3}
		if r.Summary {
			r.Start, r.End = 0, 2
		}
		t := &speedtest.Transfer{Bytes: 125_000_000, BitsPerSecond: 1e9}
		if o.UDP {
			t.Packets, t.Lost, t.JitterMS = 1000, &lost, &jitter
		} else {
			t.Retransmits = &again
		}
		if !o.Reverse {
			r.Sent = t
		}
		if o.Reverse || o.Both {
			r.Received = t
		}
		if err := emit(r); err != nil {
			return err
		}
	}
	return nil
}

// Capture implements api.Platform.
func (m *Machine) Capture(_ context.Context, o api.CaptureOptions, w io.Writer) error {
	_, err := fmt.Fprintf(w, "%+v\n", o)
	return err
}

// Services implements api.Health.
func (*Machine) Services() ([]health.Service, error) {
	return []health.Service{{Name: "bird", Help: "Routing", Interrupts: "all BGP sessions", User: "bird", PID: 7, Healthy: true, Uptime: 3700, Memory: 5 << 20, CPU: 1.5, Limit: &health.Limit{Max: 64 << 20, Used: 16 << 20, Ends: 1}}, {Name: "axion", Problem: "no answer", Restarts: 2},
		{Name: "ntp", Help: "Sets the clock", Part: true, Healthy: true, Uptime: 61, Restarts: 1, LastError: "panic: broken"}}, nil
}

// Restart implements api.Health.
func (m *Machine) Restart(name string) error {
	if name != "bird" && name != "axion" && name != "ntp" {
		return health.ErrUnknown
	}
	return m.call("restart " + name)
}

// UseCertificate implements system.SecureListener.
func (*Machine) UseCertificate(string) {}

// DynamicDNS implements api.DynamicDNS.
type DynamicDNS struct{ M *Machine }

// Status implements api.DynamicDNS.
func (DynamicDNS) Status() []dyndns.Status {
	return []dyndns.Status{
		{Name: "edge1.example.net", Provider: "home", Interface: "eth0", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}, Updated: time.Now()},
		{Name: "lab.example.net", Provider: "home", Interface: "eth1", Addresses: []netip.Addr{}, Error: "eth1 has no address for it", NextAttempt: time.Now().Add(time.Minute)},
	}
}

// Update implements api.DynamicDNS.
func (d DynamicDNS) Update(name string, adopt bool) error {
	if name != "edge1.example.net" {
		return fmt.Errorf("%w: %s", dyndns.ErrUnknown, name)
	}
	return d.M.call(fmt.Sprintf("update DNS %s %v", name, adopt))
}

// Backups implements api.Backups.
type Backups struct{ M *Machine }

// Status implements api.Backups.
func (Backups) Status() []backup.Status {
	return []backup.Status{{Name: "repo", URL: "git@git.example.net:me/routers.git", Branch: "main", Directory: "r1", Commit: "0123456789abcdef", Pushed: time.Unix(0, 0).UTC(),
		Waiting: 2, Error: "connection refused", NextAttempt: time.Now().Add(time.Minute), PublicKey: "ssh-ed25519 AAAA"}}
}

// Push implements api.Backups.
func (b Backups) Push(name string, adopt bool) error {
	if name != "repo" {
		return backup.ErrUnknown
	}
	return b.M.call(fmt.Sprintf("push %s %v", name, adopt))
}

// Status implements api.Certificates.
func (*Machine) Status() []certs.Status {
	return []certs.Status{
		{Name: "web", Source: certs.SourceACME, Domains: []string{"r1.example.net"}, Valid: true, Issuer: "CN=Fake CA", NotAfter: time.Now().Add(60*24*time.Hour + time.Minute)},
		{Name: "new", Source: certs.SourceACME, Domains: []string{"r2.example.net"}, Error: "no address for r2.example.net", NextAttempt: time.Now().Add(time.Hour)},
	}
}

// Authorities lists two certificates of the same private authority, and another one.
func Authorities() []outbound.AuthorityStatus {
	now := time.Now().Truncate(time.Second)
	l := []outbound.AuthorityStatus{
		{Name: "internal", Subject: "CN=Example Root CA 1,O=Example", NotAfter: now.Add(-time.Hour)},
		{Name: "internal", Subject: "CN=Example Root CA 2,O=Example", NotAfter: now.Add(1000 * 24 * time.Hour), Valid: true},
		{Name: "lab", Subject: "CN=Lab", NotBefore: now.Add(time.Hour), NotAfter: now.Add(24 * time.Hour), OnlyNamed: true},
	}
	for i := range l {
		l[i].Fingerprint = strings.Repeat(fmt.Sprint(i), 64)
	}
	return l
}

// Renew implements api.Certificates.
func (m *Machine) Renew(name string) error {
	if name != "web" {
		return certs.ErrUnknown
	}
	return m.call("renew " + name)
}

// Leases implements api.DHCP.
func (*Machine) Leases() []dhcp.Lease {
	return []dhcp.Lease{{Interface: "eth0", Address: netip.MustParsePrefix("192.0.2.1/24"), Server: "192.0.2.254", Expires: time.Now().Add(time.Hour + 30*time.Second),
		Routes: []dhcp.Route{{Destination: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("192.0.2.254")}}, DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}}
}

// Summary implements api.Routing.
func (*Machine) Summary(context.Context) (bird.Summary, error) {
	return bird.Summary{Memory: 100 << 20, Tables: []*bird.Table{{Family: "inet", Networks: 1000000, Routes: 2000000, Installed: 5}, {Instance: "red", Family: "inet6", Networks: 1}}}, nil
}

// Connections implements api.Routing.
func (*Machine) Connections(context.Context) ([]*bird.Connection, error) {
	return []*bird.Connection{
		{Kind: bird.RPKI, Name: "cache", Up: true, State: "up Established", RPKI: &bird.Cache{Address: "192.0.2.9", Port: 3323, Instance: "mgmt", Version: "2", Session: "7", Serial: "42",
			Updated: number(75), Refresh: number(3525), RefreshInterval: 3600, Expire: number(7125), ExpireInterval: 7200, IPv4: 400000, IPv6: 100000}},
		{Kind: bird.RPKI, Name: "lost", State: "down", RPKI: &bird.Cache{}},
		{Kind: bird.BMP, Name: "collector", State: "start"}}, nil
}

// Advertisements implements api.Routing.
func (*Machine) Advertisements(context.Context) ([]bird.Advertisement, error) {
	return []bird.Advertisement{{Interface: "eth1", Lifetime: 1800, Sent: time.Now().Add(-5 * time.Minute).UTC().Format(time.RFC3339), Next: 205.2}, {Interface: "eth1.30", Next: 9}}, nil
}

func number(n int) *int { return &n }

// Origins implements api.Routing.
func (*Machine) Origins(_ context.Context, q bird.OriginQuery) ([]*bird.Origin, bool, error) {
	if q.Server == "nobody" {
		return nil, false, fmt.Errorf("%w: there is no RPKI server nobody", bird.ErrQuery)
	}
	if q.AS != nil && *q.AS != 65001 {
		return []*bird.Origin{}, false, nil
	}
	return []*bird.Origin{{Prefix: "192.0.2.0/24", MaxLength: 25, AS: 65001, Servers: []string{"cache"}}}, q.Limit == 1, nil
}

// Clear implements api.Routing.
func (m *Machine) Clear(_ context.Context, instance, neighbor string, soft bool) error {
	if neighbor == "192.0.2.9" {
		return fmt.Errorf("%w: there is no neighbor 192.0.2.9", bird.ErrQuery)
	}
	return m.call(fmt.Sprintf("clear %q %s %v", instance, neighbor, soft))
}

// ClearCache implements api.Routing.
func (m *Machine) ClearCache(_ context.Context, server string) error {
	if server == "nobody" {
		return fmt.Errorf("%w: there is no RPKI server nobody", bird.ErrQuery)
	}
	return m.call("clear cache " + server)
}

// Neighbors implements api.Status.
func (*Machine) Neighbors() ([]netif.Neighbor, error) {
	return []netif.Neighbor{{Address: netip.MustParseAddr("192.0.2.2"), MAC: "02:00:00:00:00:02", Interface: "eth0", State: "reachable"}}, nil
}

// ClearNeighbors implements api.Status.
func (*Machine) ClearNeighbors(q netif.NeighborQuery) (int, error) {
	switch {
	case q.Interface != "" && q.Interface != "eth0":
		return 0, netif.NeighborError{Missing: true, Text: "there is no interface " + q.Interface}
	case q.Address.IsValid() && q.Address != netip.MustParseAddr("192.0.2.2"):
		return 0, netif.NeighborError{Missing: true, Text: "there is no neighbor " + q.Address.String()}
	}
	return 1, nil
}

// MACs implements api.Status.
func (*Machine) MACs() ([]netif.LearnedMAC, error) {
	return []netif.LearnedMAC{{MAC: "02:00:00:00:00:03", Interface: "vxlan10", Bridge: "bridge1", Remote: netip.MustParseAddr("198.51.100.1")}, {MAC: "02:00:00:00:00:04", Interface: "eth5", Bridge: "bridge1"}}, nil
}

// Offloading implements api.Status.
func (*Machine) Offloading(name string) ([]netif.Offloading, error) {
	if name != "" && name != "eth0" {
		return []netif.Offloading{}, nil
	}
	return []netif.Offloading{{
		Interface: "eth0", Driver: "e1000", Queues: netif.Amount{Have: 2, Max: 4}, RxRing: netif.Amount{Have: 256, Max: 4096},
		Features: []netif.Feature{{Name: "rx-checksum", On: true}, {Name: "tx-checksum-ipv4"}, {Name: "tx-tcp-segmentation", On: true}, {Name: "rx-gro", On: true}, {Name: "rx-lro", Fixed: true}},
		Counters: []netif.QueueCounters{{Queue: 0, RxPackets: new(uint64(1234567)), RxDropped: new(uint64(8))}, {Queue: 1, TxPackets: new(uint64(3))}}, Interrupts: []uint64{9, 0},
	}}, nil
}

// Pluggables implements api.Status.
func (*Machine) Pluggables(name string, _ bool) ([]netif.Pluggable, error) {
	if name != "" && name != "eth0" {
		return []netif.Pluggable{}, nil
	}
	limits := &netif.Limits{LowAlarm: -20, LowWarning: -18, HighWarning: 1, HighAlarm: 3}
	return []netif.Pluggable{{
		Interface: "eth0", ReadAt: time.Now().Add(-12 * time.Second), Type: "SFP", Vendor: "ACME", Part: "LR", Serial: "S1", Wavelength: 1310, Temperature: &netif.Reading{Value: 30}, Voltage: &netif.Reading{Value: 3.3},
		Lanes: []netif.Lane{{Bias: netif.Reading{Value: 35}, TxPower: netif.Reading{Value: -2, Limits: limits}, RxPower: netif.Reading{Value: -19, Limits: limits}}},
	}}, nil
}

// Slow is a host whose path is never complete.
var Slow = netip.MustParseAddr("192.0.2.250")

// probe simulates a path with one silent hop.
func (m *Machine) probe(ctx context.Context, o probe.Options, emit func(probe.Result) error) error {
	m.Probed = o
	if o.Paths > 0 {
		return twoWays(o, emit)
	}
	round := func(n int) []probe.Result {
		if o.Hops == 0 {
			return []probe.Result{{Round: n, Kind: probe.Reply, From: o.Target, RTT: 1.5 * float64(n), TTL: 60, Bytes: 64}}
		}
		return []probe.Result{
			{Round: n, Hop: 1, Kind: probe.Exceeded, From: netip.MustParseAddr("127.0.0.1"), RTT: 0.5},
			{Round: n, Hop: 2, Kind: probe.Timeout},
			{Round: n, Hop: 3, Kind: probe.Reply, From: o.Target, RTT: 12},
		}
	}
	for n := 1; o.Count == 0 || n <= o.Count; n++ {
		for _, r := range round(n) {
			if o.Target == Slow && r.Hop == 3 {
				<-ctx.Done()
				return nil
			}
			if err := emit(r); err != nil {
				return err
			}
		}
		if o.Count == 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	return nil
}

// twoWays simulates two routers that share the flows. Behind the second one, every
// fourth packet is lost. A Slow target does not answer.
func twoWays(o probe.Options, emit func(probe.Result) error) error {
	var out []probe.Result
	for flow := 1; flow <= o.Paths; flow++ {
		add := func(r probe.Result) {
			if o.Target == Slow && r.Kind == probe.Reply {
				r = probe.Result{Round: r.Round, Hop: r.Hop, Kind: probe.Timeout}
			}
			r.Flow, r.SourcePort = flow, 40000+flow
			out = append(out, r)
		}
		add(probe.Result{Round: 1, Hop: 1, Kind: probe.Exceeded, From: netip.MustParseAddr("127.0.0.1"), RTT: 0.5})
		add(probe.Result{Round: 1, Hop: 2, Kind: probe.Exceeded, From: netip.AddrFrom4([4]byte{198, 51, 100, byte(2 - flow%2)}), RTT: 1})
		add(probe.Result{Round: 1, Hop: 3, Kind: probe.Timeout})
		add(probe.Result{Round: 1, Hop: 4, Kind: probe.Reply, From: o.Target, RTT: 12})
		for n := 1; n <= o.Count; n++ {
			if flow%2 == 0 && n%4 == 0 {
				add(probe.Result{Round: n, Kind: probe.Timeout})
			} else {
				add(probe.Result{Round: n, Kind: probe.Reply, From: o.Target, RTT: 12})
			}
		}
	}
	for _, r := range out {
		if err := emit(r); err != nil {
			return err
		}
	}
	return nil
}

// searchMTU simulates a path with a limit that the first router reports.
func (m *Machine) searchMTU(_ context.Context, o probe.Options, emit func(probe.Result) error) (probe.PathMTU, error) {
	m.Probed = o
	router := netip.MustParseAddr("127.0.0.1")
	tooBig := probe.Result{Round: 1, Kind: probe.Unreachable, From: router, Detail: "packet too big", MTU: 1400, Size: 1500}
	again := tooBig
	again.Size = 1401
	for _, r := range []probe.Result{tooBig, {Round: 1, Kind: probe.Reply, From: o.Target, RTT: 12, TTL: 60, Size: 1400}, again} {
		if err := emit(r); err != nil {
			return probe.PathMTU{}, err
		}
	}
	return probe.PathMTU{Reached: true, MTU: 1400, TooLarge: 1401, Interface: "eth0", InterfaceMTU: 1500, Limits: []probe.Limit{{From: router, MTU: 1400}}, Complete: true}, nil
}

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
func (m *Machine) Upgrade(r io.Reader, o api.UpgradeOptions) (*image.Manifest, error) {
	b, err := io.ReadAll(r)
	m.UpgradeOptions = o
	m.Upgraded = string(b)
	return manifest, err
}

// RollbackSoftware implements api.Platform.
func (m *Machine) RollbackSoftware() (*image.Manifest, error) {
	return manifest, m.call("software rollback")
}

// BootSlot implements api.Platform.
func (m *Machine) BootSlot(slot string) (*image.Manifest, error) {
	if slot != "a" && slot != "b" {
		return nil, image.ErrNoSlot
	}
	return manifest, m.call("boot " + slot)
}

// Filters implements api.Firewall.
func (*Machine) Filters(context.Context) ([]firewall.Filter, error) {
	return []firewall.Filter{
		{Name: firewall.SourceCheck, Terms: []firewall.Term{{Name: "eth1/inet6", Action: "discard", Packets: 3, Bytes: 180}}},
		{Name: firewall.ControlPlane, Terms: []firewall.Term{{Name: "icmp", Action: "discard", Limit: 200}, {Name: "management", Action: "discard", Limit: 20, PerSource: true, Packets: 5, Bytes: 300}}},
		{Name: "F", Places: []string{"input", "output"}, Terms: []firewall.Term{{Name: "T", Action: "accept", Log: true, Limit: 7, Packets: 1, Bytes: 60}, {Name: "CUSTOMER", Action: "accept", Packets: 912_345, Bytes: 1 << 30, MaximumRate: 100e6, ExcessPackets: 4_711, ExcessBytes: 6 << 20}, {Name: firewall.DefaultTerm, Action: "discard", Packets: 1204331, Bytes: 5 << 30}}},
		{Name: "SPARE", Terms: []firewall.Term{{Name: firewall.DefaultTerm, Action: "accept"}}},
	}, nil
}

// Rules implements api.Firewall.
func (*Machine) Rules(context.Context) (string, error) { return "table inet axion {\n}\n", nil }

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
	m := &Machine{Log: logs.NewBuffer(1 << 20)}
	for i, e := range []logs.Entry{{Level: logs.Info, Source: logs.Bird, Message: "one"}, {Level: logs.Error, Source: logs.Kernel, Message: "TWO"}, {Level: logs.Debug, Source: logs.Axion, Message: "three"}} {
		e.Time = time.Date(2026, 1, 2, 3, 4, i, 0, time.UTC)
		m.Log.Append(e)
	}
	log := slog.New(slog.DiscardHandler)
	dir := t.TempDir()
	e, err := engine.New(engine.DirStore{Dir: filepath.Join(dir, "commits"), Keep: 50}, log,
		routing.Feature{Daemon: m, SetStations: func([]relay.Target) {}},
		system.Feature{SetHostname: func(string) error { return nil }, ResolvConf: filepath.Join(dir, "resolv.conf"), API: m, SSH: &SSH{}, SetCertificates: func([]certs.Request) {}, SetDevice: func(string) {}, LearnedDNS: func(string) []string { return nil }},
		backupfeature.Feature{Configure: func([]backup.Destination) {}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Boot(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	m.Calls = nil
	a := auth.New(e.Running)
	a.FailDelay = 0
	return &api.Server{Engine: e, Auth: a, Status: m, Routing: m, Firewall: m, NAT: NAT{}, NAT64: NAT64{}, Platform: m, Health: m, Memory: Memory{m}, Clock: Clock{m}, CPU: CPU{}, Gateways: Gateways{}, Maintenance: Maintenance{m}, DHCPRelay: DHCPRelay{}, LLDP: LLDP{}, DNS: DNS{m}, VRRP: VRRP{}, BMP: BMP{}, SFlow: SFlow{}, SpeedServer: SpeedServer{}, Guest: Guest{}, DHCP: m, Certificates: m, Authorities: Authorities, Backups: Backups{m}, DynamicDNS: DynamicDNS{m}, Log: log, Fingerprint: "f1f2",
		Logs: m.Log, Probe: m.probe, SearchMTU: m.searchMTU, Resolver: m.resolver(),
		Collect:  collector.Sources{Status: m, Routing: m, Firewall: m, NAT: NAT{}, NAT64: NAT64{}, Platform: m, Health: m, Memory: Memory{m}, Clock: Clock{m}, CPU: CPU{}, Gateways: Gateways{}, Maintenance: Maintenance{m}, Places: Places, DHCPRelay: DHCPRelay{}, LLDP: LLDP{}, DNS: DNS{m}, VRRP: VRRP{}, SFlow: SFlow{}, Logs: m.Log, Certificates: m, Authorities: Authorities, Backups: Backups{m}, DynamicDNS: DynamicDNS{m}, Sources: a.Sources, Log: log}.Collect,
		Download: m.download}, m
}

// CPU implements api.CPU, with a processor that is full of packets.
type CPU struct{}

// Usage implements api.CPU.
func (CPU) Usage() cpu.Usage {
	idle, full := cpu.Split{Programs: 2, Stolen: 1, Idle: 97}, cpu.Split{Kernel: 5, Packets: 94, Idle: 1}
	all := cpu.Split{Programs: 1, Kernel: 2.5, Packets: 47, Stolen: 0.5, Idle: 49}
	of := func(name string, s cpu.Split) cpu.Processor {
		return cpu.Processor{Name: name, Now: s, Minute: s, FiveMinutes: s, FifteenMinutes: s, Seconds: s}
	}
	return cpu.Usage{Load: [3]float64{1.5, 1.25, 1}, All: of("all", all), Processors: []cpu.Processor{of("0", idle), of("1", full)}}
}

// Processes implements api.CPU.
func (CPU) Processes(context.Context) ([]cpu.Process, error) {
	return []cpu.Process{{PID: 7, Name: "bird", User: "bird", Percent: 73.5, Seconds: 90, Memory: 5 << 20, Swapped: 1 << 20, Uptime: 3700},
		{PID: 12, Name: "ksoftirqd/1", User: "root", Kernel: true, Percent: 10, Seconds: 4, Uptime: 61}}, nil
}

// Memory implements api.Memory, on a machine that has too little.
type Memory struct{ M *Machine }

// Status implements api.Memory.
func (Memory) Status() memguard.Status {
	now := time.Now()
	return memguard.Status{Stalled: 1.5, Stops: 2, LastStop: now, HeldUntil: now.Add(10 * time.Minute), Reason: "nothing could run"}
}

// Resume implements api.Memory.
func (f Memory) Resume(context.Context) error { return f.M.call("resume") }

// Maintenance implements api.Maintenance, with a router, a neighbor and an interface in it.
type Maintenance struct{ M *Machine }

// Work implements api.Maintenance.
func (Maintenance) Work() []maintenance.Work {
	now := time.Now()
	return []maintenance.Work{
		{Since: now.Add(-time.Hour), Until: now.Add(time.Hour), Text: "new power supply"},
		{Target: maintenance.Target{Instance: "red", Neighbor: "192.0.2.3"}, Since: now.Add(-time.Minute), CloseSessions: true},
		{Target: maintenance.Target{Interface: "eth1"}, Since: now.Add(-time.Minute)},
	}
}

// Drained implements api.Maintenance.
func (m Maintenance) Drained() maintenance.Scope {
	return maintenance.Scope{Interfaces: []string{"eth1", "gre1"}, Neighbors: []maintenance.Target{m.Work()[1].Target, {Neighbor: "fe80::1%eth1"}},
		Gateways: []gateway.Check{{Address: netip.MustParseAddr("192.0.2.1"), Interval: 1}, {Address: netip.MustParseAddr("192.0.2.1"), Interval: 2}}}
}

// Status implements api.Maintenance.
func (m Maintenance) Status(context.Context) ([]maintenance.Status, error) {
	w := m.Work()
	w[0].Kept = []maintenance.Target{{Neighbor: "192.0.2.2"}}
	return []maintenance.Status{
		{Work: w[0], Sessions: []maintenance.Session{{Target: maintenance.Target{Neighbor: "192.0.2.2"}, State: "Established", Active: 12, Advertised: 3, Interface: "eth0", Rates: &netif.Rates{RxBits: 1500, TxBits: 20}}},
			Groups: []vrrp.Status{{Interface: "eth1", Group: 10, Family: "inet", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, State: vrrp.Standby, Priority: 2, Configured: 200, Router: "192.0.2.3", Since: time.Now().Add(-time.Minute), Reason: "192.0.2.3 has a higher priority", Draining: true}}},
		{Work: w[1], Sessions: []maintenance.Session{{Target: w[1].Target, State: "Down"}}},
		{Work: w[2], Rates: &netif.Rates{RxBits: 2500, TxBits: 30}, Sessions: []maintenance.Session{{Target: maintenance.Target{Neighbor: "fe80::1%eth1"}, State: "Established", Active: 5, Interface: "eth1"}}},
	}, nil
}

// Start implements api.Maintenance.
func (m Maintenance) Start(_ context.Context, t maintenance.Target, text string, d time.Duration) error {
	return m.M.call(fmt.Sprintf("start %q %q %q %v", t.Instance, t.Neighbor+t.Interface, text, d))
}

// CloseSessions implements api.Maintenance.
func (m Maintenance) CloseSessions(_ context.Context, t maintenance.Target) error {
	return m.M.call(fmt.Sprintf("close-sessions %q %q", t.Instance, t.Neighbor+t.Interface))
}

// Restart implements api.Maintenance.
func (m Maintenance) Restart(_ context.Context, text string, longest time.Duration) error {
	return m.M.call(fmt.Sprintf("restart %q %v", text, longest))
}

// Stop implements api.Maintenance. Nothing else than the neighbors in Status can end.
func (m Maintenance) Stop(_ context.Context, t maintenance.Target) error {
	if t.Neighbor == "192.0.2.9" {
		return maintenance.ErrRequest
	}
	return m.M.call(fmt.Sprintf("stop %q %q", t.Instance, t.Neighbor+t.Interface))
}

// Packages implements api.Platform.
func (*Machine) Packages() ([]packages.Component, error) {
	return []packages.Component{{Name: "bird", Version: "3.4.1-r0", Kind: "alpine", License: "GPL-2.0-or-later"}, {Name: "stdlib", Version: "1.27.1", Kind: "go"}}, nil
}

// DHCPRelay implements api.DHCPRelay.
type DHCPRelay struct{}

// Status implements api.DHCPRelay.
func (DHCPRelay) Status() []dhcprelay.Status {
	return []dhcprelay.Status{
		{Interface: "eth1", Family: "inet", Servers: []netip.Addr{netip.MustParseAddr("192.0.2.67"), netip.MustParseAddr("192.0.2.68")}, Requests: 12, Replies: 11, Dropped: 1},
		{Interface: "eth1", Family: "inet6", Instance: "red", Servers: []netip.Addr{netip.MustParseAddr("2001:db8:1234:5678:9abc:def0:1234:5678")}, Requests: 3, Replies: 3},
	}
}

// VRRP implements api.VRRP, with a group of each state.
type VRRP struct{}

// Status implements api.VRRP.
func (VRRP) Status() []vrrp.Status {
	now := time.Now()
	return []vrrp.Status{
		{Interface: "eth1", Group: 10, Family: "inet", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, State: vrrp.Active, Priority: 200, Configured: 200, Router: "192.0.2.2",
			Since: now.Add(-time.Hour), Reason: "no active router was heard", Changes: 2},
		{Interface: "eth1", Group: 10, Family: "inet6", Instance: "red", Addresses: []netip.Addr{netip.MustParseAddr("fe80::1"), netip.MustParseAddr("2001:db8:1234:5678::1")}, State: vrrp.Standby, Priority: 50, Configured: 200, Router: "fe80::5054:ff:fe12:3456",
			Since: now.Add(-time.Minute), Reason: "fe80::5054:ff:fe12:3456 has a higher priority", Changes: 3, Missing: []string{"interface eth0", "route 2001:db8::/32"}},
		{Interface: "eth2.100", Group: 1, Family: "inet", Addresses: []netip.Addr{netip.MustParseAddr("198.51.100.1")}, State: vrrp.Down, Priority: 100, Configured: 100, Since: now.Add(-time.Minute), Reason: "the interface is down"},
	}
}

// BMP implements api.BMP, with a station in each state that matters.
type BMP struct{}

// Status implements api.BMP.
func (BMP) Status() []relay.Status {
	now := time.Now()
	last, next, broken := now.Add(-2*time.Hour), now.Add(2*time.Hour+30*time.Second), now.Add(-time.Minute)
	return []relay.Status{
		{Name: "collector", Host: "bmp.example.net", Address: "192.0.2.60", Port: 11019, Instance: "mgmt", Monitor: []string{"pre-policy", "post-policy"}, BufferLimit: 64 << 20,
			State: relay.Connected, Since: now.Add(-time.Hour), Local: "192.0.2.10:40112", Remote: "192.0.2.60:11019", Sent: 1234567, LastSent: &last, Queued: 2000,
			Connections: 2, LastError: "closed by the station", LastErrorAt: &broken},
		{Name: "lost", Host: "2001:db8:1234:5678::60", Address: "2001:db8:1234:5678::60", Port: 1790, LocalAddress: "2001:db8::1", Monitor: []string{"post-policy"}, BufferLimit: 1 << 30,
			State: relay.Waiting, Since: now.Add(-time.Minute), Failed: 4, NextAttempt: &next, LastError: "connection refused", LastErrorAt: &broken},
		{Name: "unknown", Host: "nowhere.example.net", Port: 11019, Monitor: []string{"post-policy"}, BufferLimit: 1 << 30, State: relay.Unresolved, Since: now.Add(-time.Hour)},
	}
}

// Clear implements api.BMP.
func (BMP) Clear(station string) error {
	if station != "collector" {
		return relay.ErrUnknown
	}
	return nil
}

// SpeedServer implements api.SpeedServer.
type SpeedServer struct{}

// Status implements api.SpeedServer.
func (SpeedServer) Status() speedtest.ServerStatus {
	at := time.Date(2027, 1, 2, 14, 5, 0, 0, time.UTC)
	return speedtest.ServerStatus{
		ServerOptions: &speedtest.ServerOptions{Port: 5201, MaxDuration: 60, Instance: "red", Bitrate: 1e9}, Running: true,
		Tests: []speedtest.Served{
			{At: at, From: netip.MustParseAddr("2001:db8::9"), UDP: true, Duration: 10, Sent: 941e6, Received: 938e6},
			{At: at, From: netip.MustParseAddr("192.0.2.9"), Duration: 2.4, Received: 2e9, Error: "total required bandwidth is larger than server limit"},
			{At: at, Error: "client's requested duration exceeds the server's maximum permitted limit"},
		},
	}
}

// SFlow implements api.SFlow, with a collector that works and one that does not.
type SFlow struct{}

// Status implements api.SFlow.
func (SFlow) Status() sflow.Status {
	return sflow.Status{Agent: "192.0.2.1", Lost: 12,
		Interfaces: []sflow.InterfaceStatus{{Name: "eth0", Index: 2, Rate: 1000, Samples: 81234}, {Name: "eth1.100", Rate: 100}},
		Collectors: []sflow.CollectorStatus{
			{Name: "flows", Address: netip.MustParseAddrPort("192.0.2.50:6343"), Datagrams: 13539},
			{Name: "billing", Address: netip.MustParseAddrPort("[2001:db8:1234:5678:9abc:def0:1234:5678]:6343"), Instance: "CUSTOMER-A", Datagrams: 5, Failed: 7, Error: "connect: network is unreachable"},
		}}
}

// LLDP implements api.LLDP, with a switch that says a lot and one that says nothing.
type LLDP struct{}

// Neighbors implements api.LLDP.
func (LLDP) Neighbors() []lldp.Neighbor {
	now := time.Now()
	return []lldp.Neighbor{
		{Interface: "eth0", Chassis: "02:00:5e:00:53:01", Port: "TenGigabitEthernet1/0/24", PortDescription: "edge1 uplink", System: "switch1.lab.example.net",
			Description: "Example OS, Version 17.12.4, a long description of the software", Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.5"), netip.MustParseAddr("2001:db8::5")},
			Since: now.Add(-time.Hour), Expires: now.Add(100 * time.Second)},
		{Interface: "eth1", Chassis: "02:00:5e:00:53:02", Port: "02:00:5e:00:53:03", Addresses: []netip.Addr{}, Since: now.Add(-time.Minute), Expires: now.Add(time.Minute)},
	}
}

// DNS implements api.DNS, with a server that works and one that waits.
type DNS struct{ M *Machine }

var zoneVersion = dns.Version{Time: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC), User: "automation", SHA256: strings.Repeat("0123abcd", 8), Size: 1234}

var editedVersion = dns.Version{Time: zoneVersion.Time, User: "jo", SHA256: strings.Repeat("89abcdef", 8), Size: 1240, Edited: []string{"mail.example.net. MX", "www.example.net. A"}}

// Status implements api.DNS.
func (DNS) Status() dns.Status {
	return dns.Status{Servers: []dns.ServerStatus{
		{Name: "ns1", State: dns.Answering, Since: time.Now().Add(-time.Hour), Announced: true, Addresses: []netip.Addr{}, ServiceAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("2001:db8::53")}, Failures: 1, Zones: []dns.ZoneStatus{
			{Name: "example.net", Contents: &zoneVersion, Loaded: true, Signed: true, SignaturesUntil: time.Date(2027, 1, 13, 12, 0, 0, 0, time.UTC), Keys: []dns.KeyStatus{
				{Name: "k2026", Role: dns.CSK, Algorithm: "ecdsap256sha256", Tag: 30499, Signs: true, DS: "example.net. IN DS 30499 13 2 " + strings.Repeat("0123ABCD", 8)},
				{Name: "k2027", Role: dns.ZSK, Algorithm: "ecdsap256sha256", Tag: 1234}}},
			{Name: "0/25.2.0.192.in-addr.arpa", Contents: &zoneVersion, Problem: "the server does not answer"},
			{Name: "example.org", Contents: &editedVersion, Loaded: true}}},
		{Name: "ns2", Instance: "red", State: dns.Waiting, Problem: "no zone has contents", Since: time.Now(), Addresses: []netip.Addr{netip.MustParseAddr("2001:db8:1234:5678:9abc:def0:1234:5678")}, ServiceAddresses: []netip.Addr{}, Zones: []dns.ZoneStatus{
			{Name: "d.c.b.a.8.7.6.5.4.3.2.1.8.b.d.0.1.0.0.2.ip6.arpa"}}}},
		Unused: []dns.Stored{{Server: "old", Zone: "example.org"}}}
}

func (d DNS) put(z dns.Stored, what string) (dns.Version, bool, error) {
	return zoneVersion, true, d.M.call(fmt.Sprintf("zone %s %s %s", z.Server, z.Zone, what))
}

// Text implements api.DNS.
func (DNS) Text(z dns.Stored, version int) (string, error) {
	if version > 1 {
		return "", dns.ErrNothing
	}
	return fmt.Sprintf("; version %d of %s on %s\n@ 300 SOA ns hostmaster 1 2 3 4 5\n", version, z.Zone, z.Server), nil
}

// History implements api.DNS.
func (DNS) History(dns.Stored) ([]dns.Version, error) {
	return []dns.Version{editedVersion, zoneVersion}, nil
}

// Put implements api.DNS.
func (d DNS) Put(_ context.Context, z dns.Stored, user, text string) (dns.Version, bool, error) {
	if text == "bad" {
		return dns.Version{}, false, dns.ContentError{Line: 1, What: "bad contents"}
	}
	return d.put(z, fmt.Sprintf("from %s: %s", user, text))
}

// Rollback implements api.DNS.
func (d DNS) Rollback(_ context.Context, z dns.Stored, version int, _ string) (dns.Version, bool, error) {
	return d.put(z, fmt.Sprintf("rollback %d", version))
}

// Edit implements api.DNS.
func (d DNS) Edit(_ context.Context, z dns.Stored, _ string, c dns.Change, r dns.Records, v dns.Values) (dns.Version, bool, error) {
	if z.Zone == "damaged.example" {
		return dns.Version{}, false, dns.ErrOnlyEarlier
	}
	ttl := ""
	if v.TTL != nil {
		ttl = fmt.Sprint(*v.TTL, " ")
	}
	return d.put(z, fmt.Sprintf("%s %s %s %s%q", c, r.Name, r.Type, ttl, v.Values))
}

// Forget implements api.DNS.
func (d DNS) Forget(z dns.Stored) error {
	_, _, err := d.put(z, "forget")
	return err
}

// Gateways implements api.Gateways, with one that does not answer.
type Gateways struct{}

// Status implements api.Gateways.
func (Gateways) Status() []gateway.Status {
	check := gateway.Check{Address: netip.MustParseAddr("192.0.2.1"), Interval: time.Second, Failures: 3, Successes: 10}
	other := check
	other.Address, other.Interface, other.Instance = netip.MustParseAddr("fe80::1"), "eth1", "red"
	return []gateway.Status{
		{Check: check, Up: true, Since: time.Now().Add(-time.Hour), RTT: 0.42, Sent: 3600, Lost: 36},
		{Check: other, Since: time.Now().Add(-time.Minute), Sent: 60, Lost: 60},
	}
}

// Clock implements api.Clock, with a server that does not answer.
type Clock struct{ *Machine }

// Status implements api.Clock.
func (Clock) Status() clock.Status {
	return clock.Status{Now: time.Now(), Synchronized: true, Configured: true, Offset: 1500 * time.Microsecond, LastSync: time.Now(), Sources: []clock.Source{
		{Name: "ntp.example.net", Address: "192.0.2.123", Stratum: 2, Offset: 1500 * time.Microsecond, Delay: 12 * time.Millisecond, Selected: true},
		{Name: "192.0.2.124", Address: "192.0.2.124", Error: "no answer"}}}
}

// Set implements api.Clock.
func (c Clock) Set(t time.Time) error { return c.call("clock " + t.UTC().Format(time.DateTime)) }

// Guest implements api.Guest, with a host that asks for too much.
type Guest struct{}

// Status implements api.Guest.
func (Guest) Status() guest.Status {
	return guest.Status{Virtual: true, Machine: "QEMU Standard PC", Offered: true, Enabled: true, Allowed: guest.Permissions{Identity: true, Addresses: true, Freeze: true},
		Requests: []guest.Request{{Name: "guest-exec", Count: 1, Last: time.Now().Add(-2 * time.Hour), Refused: true}, {Name: "guest-ping", Count: 12, Last: time.Now()}}}
}

// NAT64 implements api.NAT64, with two clients.
type NAT64 struct{}

// State implements api.NAT64.
func (NAT64) State(context.Context) (nat64feature.State, error) {
	return nat64feature.State{
		Enabled: true, Prefix: "64:ff9b::/96", Address: "192.0.2.64/30", Ports: "1024-32767", Outside: "upstream", Sessions: 1000,
		Status:  nat64.Status{Clients: 2, Limit: 4096, Largest: 2, Share: 1024, Unsupported: 3, Unknown: 1},
		Refused: nat64feature.Refused{Sources: 12, Excess: 1500},
	}, nil
}

// Recent implements api.NAT64.
func (x NAT64) Recent(ctx context.Context) (nat64feature.State, error) { return x.State(ctx) }

// Clients implements api.NAT64.
func (NAT64) Clients() ([]nat64.Client, error) {
	return []nat64.Client{
		{Address: netip.MustParseAddr("2001:db8:10::5"), Inside: netip.MustParseAddr("240.0.0.2"), Idle: 7},
		{Address: netip.MustParseAddr("2001:db8:10::7"), Inside: netip.MustParseAddr("240.0.0.3"), Idle: 3700},
	}, nil
}

// NAT implements api.NAT.
type NAT struct{}

// Rules implements api.NAT.
func (NAT) Rules(context.Context) ([]nat.Rule, error) {
	return []nat.Rule{{Direction: nat.Source, Name: "LAN", Connections: 42}}, nil
}

// Translations implements api.NAT. There are more if the query is for all.
func (NAT) Translations(within netip.Prefix, _ int) ([]nat.Translation, bool, error) {
	end := func(s string) nat.End {
		a := netip.MustParseAddrPort(s)
		return nat.End{Address: a.Addr(), Port: a.Port()}
	}
	out, in := end("192.0.2.10:51000"), end("[fd00::80]:80")
	l := []nat.Translation{
		{Protocol: "tcp", Source: end("10.0.0.5:51000"), Destination: end("198.51.100.7:443"), NewSource: &out, State: "established", Expires: 431999},
		{Protocol: "tcp", Source: end("[2001:db8::7]:40000"), Destination: end("[2001:db8:1::1]:8080"), NewDestination: &in, State: "time-wait", Expires: 65},
	}
	if within.IsValid() {
		return slices.DeleteFunc(l, func(t nat.Translation) bool { return !within.Contains(t.Source.Address) }), false, nil
	}
	return l, true, nil
}
