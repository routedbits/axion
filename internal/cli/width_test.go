package cli

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/apitest"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/dhcp"
	"github.com/routedbits/axion/internal/features/firewall"
	"github.com/routedbits/axion/internal/features/nat"
	"github.com/routedbits/axion/internal/gateway"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/probe"
)

const (
	longAddress = "2001:db8:1234:5678:9abc:def0:1234:5678"
	longText    = "Transit from the north, circuit 4711-ABC, call +49 30 1234567 before any work on it"
	longName    = "a-name-that-somebody-has-chosen-without-a-thought-for-terminals"
)

// long is a machine where everything is as long as it can be.
type long struct{ *apitest.Machine }

func (long) Links() ([]netif.Link, error) {
	big := uint64(123456789012)
	var out []netif.Link
	for _, name := range []string{"eth0", "eth10.4094"} {
		out = append(out, netif.Link{Name: name, Kind: netif.Ethernet, Up: true, Carrier: true, MTU: 9216, MAC: "02:00:00:00:00:01", Instance: "CUSTOMER-AB",
			Addresses: []netip.Prefix{netip.MustParsePrefix(longAddress + "/64")}, LastChange: time.Now().Add(-1000 * time.Hour),
			Shaping:  &netif.Shaping{Rate: 1e11, Dropped: 1e15, Classes: []netif.ShapingClass{{Name: longName, Guaranteed: 85e9, Maximum: 1e11, Packets: 1e15, Bytes: 1 << 55, Dropped: 1e15, Queued: 4 << 20}}},
			Counters: netif.Counters{RxBytes: big, TxBytes: big, RxErrors: 12345, RxCRC: big, RxLength: big, TxDropped: 1234567, TxCarrier: big, TxAborted: big},
			Hardware: &netif.Hardware{Slot: "0000:00:03.0", Driver: "mlx5_core", PermanentMAC: "52:54:00:00:00:01", LinkMode: netif.LinkMode{Speed: 100000, Duplex: "full"}},
			Rates:    &netif.Rates{Seconds: 30, RxBits: 123.45e9, TxBits: 999.99e6, RxPackets: 12345678, TxPackets: 1}})
	}
	return out, nil
}

func (long) Neighbors() ([]netif.Neighbor, error) {
	return []netif.Neighbor{{Address: netip.MustParseAddr(longAddress), MAC: "02:00:00:00:00:02", Interface: "eth10.4094", Instance: "CUSTOMER-AB", State: "unreachable"}}, nil
}

func (long) MACs() ([]netif.LearnedMAC, error) {
	return []netif.LearnedMAC{{MAC: "02:00:00:00:00:02", Interface: "vxlan9999.9999", Bridge: "bridge9999", Remote: netip.MustParseAddr(longAddress)}}, nil
}

func (long) Tunnels() ([]netif.TunnelStatus, error) {
	key := strings.Repeat("K", 43) + "="
	return []netif.TunnelStatus{{Name: "wg0", PublicKey: key, ListenPort: 51820, Peers: []netif.PeerStatus{{PublicKey: key, RxBytes: 1 << 50, TxBytes: 1 << 50, LastHandshake: time.Now()}}}}, nil
}

func (long) Sessions(context.Context) ([]*bird.Session, error) {
	family := func(name string) *bird.Family {
		return &bird.Family{Name: name, Imported: 1234567, Filtered: 123, Active: 1234567, Exported: 1234567, Limit: 2000000, UpdatesReceived: 123456789, UpdatesSent: 123456789, WithdrawsReceived: 123456789, WithdrawsSent: 123456789,
			Changes: []*bird.Changes{{Name: "import withdraws", Received: 123456789, Rejected: 1234567, Filtered: 1234567, Ignored: 1234567, Limited: 1234567, Accepted: 123456789}}}
	}
	long := &bird.Session{Instance: "CUSTOMER-AB", Neighbor: longAddress, PeerAS: 4200000001, LocalAS: 4200000002, State: established, Since: time.Now().Add(-1000 * time.Hour).UTC().Format(time.RFC3339), Description: longText,
		Families: []*bird.Family{family("inet"), family("inet6")}, LocalAddress: longAddress, Other: []string{longText, longText},
		Capabilities: []*bird.Capability{{Name: "Long-lived graceful restart", Details: []string{longText}}}}
	down := *long
	down.State, down.LastError, down.Families = "OpenConfirm", longText, nil
	return []*bird.Session{long, &down}, nil
}

func (long) Routes(_ context.Context, _ bird.RouteQuery) (bird.Page, error) {
	path := strings.Repeat("4200000001 ", 12) + "64496"
	r := bird.Route{Prefix: longAddress + "/128", Active: true, Type: "unicast", Protocol: "BGP", Preference: 100, NextHops: []string{longAddress + " on eth10.4094", "fe80::1 on eth0"}, Age: time.Now().Add(-1000 * time.Hour).UTC().Format(time.RFC3339),
		LocalPref: "4294967295", MED: "4294967295", ASPath: path, Origin: "IGP", From: longAddress, BGPNextHop: longAddress, Communities: strings.Repeat("65535:65281 ", 20), Other: []string{longText}}
	short := r
	short.Prefix, short.NextHops, short.LocalPref, short.MED, short.Active = "10.0.0.0/8", []string{"192.0.2.1 on eth0"}, "100", "", false
	return bird.Page{Routes: []*bird.Route{&r, &short}, Truncated: true, Total: 1105498}, nil
}

func (long) Leases() []dhcp.Lease {
	a := netip.MustParseAddr(longAddress)
	return []dhcp.Lease{{Interface: "eth10.4094", Instance: "CUSTOMER-AB", Address: netip.PrefixFrom(a, 128), Server: longAddress, Expires: time.Now().Add(time.Hour),
		Routes: []dhcp.Route{{Destination: netip.MustParsePrefix("::/0"), Gateway: a}}, DNS: []netip.Addr{a, a}}}
}

func (long) Filters(context.Context) ([]firewall.Filter, error) {
	return []firewall.Filter{{Name: firewall.SourceCheck, Terms: []firewall.Term{{Name: "eth1000.4094/inet6", Action: "discard", Packets: 1e15, Bytes: 1 << 55}}}, {Name: firewall.ControlPlane, Terms: []firewall.Term{{Name: "management", Action: "discard", Limit: 10000000, PerSource: true, Packets: 1e15, Bytes: 1 << 55}}}, {Name: longName, Places: []string{"input", "forward", "output"}, Terms: []firewall.Term{{Name: longName, Action: "reject", Limit: 10000000, PerSource: true, Log: true, Packets: 1e15, Bytes: 1 << 55, MaximumRate: 100e9, ExcessPackets: 1e15, ExcessBytes: 1 << 55}}}}, nil
}

func (long) Status() []gateway.Status {
	return []gateway.Status{{Check: gateway.Check{Address: netip.MustParseAddr(longAddress), Interface: "eth10.4094", Instance: "CUSTOMER-AB"}, Up: true, RTT: 1234.56, Lost: 123456, Sent: 12345678, Since: time.Now().Add(-1000 * time.Hour)}}
}

type longNAT struct{ apitest.NAT }

func (longNAT) Translations(netip.Prefix, int) ([]nat.Translation, bool, error) {
	e := nat.End{Address: netip.MustParseAddr(longAddress), Port: 65535}
	return []nat.Translation{{Protocol: "tcp", Source: e, Destination: e, NewSource: &e, State: "established", Expires: 431999}}, true, nil
}

// TestWidth runs all commands with long names and addresses on terminals of different
// widths. A serial console has 80 columns, and lines that are cut or wrapped there are
// hard to read.
func TestWidth(t *testing.T) {
	srv, m := apitest.New(t)
	x := long{m}
	srv.Status, srv.Routing, srv.Firewall, srv.DHCP, srv.Gateways, srv.NAT = x, x, x, x, x, longNAT{}
	path := filepath.Join(t.TempDir(), "sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	h := &http.Server{Handler: api.Local(srv.Handler()), ReadHeaderTimeout: time.Second}
	go func() { _ = h.Serve(l) }()
	defer func() { _ = h.Close() }()

	terminal := newConsole()
	var out strings.Builder
	s := &Shell{Client: client.Unix(path), Out: &out, User: "root", Host: "r1", screen: &screen{Terminal: terminal}, once: true}
	run := func(columns int, line string) string {
		terminal.columns, terminal.lines = columns, 24
		out.Reset()
		if err := s.Run(context.Background(), line); err != nil {
			t.Errorf("%s: %v", line, err)
		}
		return out.String()
	}
	args := map[string]string{"advertised": " neighbor " + longAddress, "received": " neighbor " + longAddress, "filter": " " + longName, "mtr": " " + longAddress, "contents": " ns1 example.net", "history": " ns1 example.net"}
	lines := []string{"show system services bird", "show interfaces detail", "show bgp neighbor " + longAddress + " detail", "show route detail", "mtr " + longAddress}
	var visit func(prefix string, cmds []*command)
	visit = func(prefix string, cmds []*command) {
		for _, c := range cmds {
			visit(prefix+c.name+" ", c.sub)
			if first := strings.Fields(prefix + c.name)[0]; c.run != nil && (first == "show" || first == "monitor") {
				switch prefix + c.name {
				case "show metrics", "show configuration", "show firewall rules", "show log", "monitor log", "monitor traffic": // as they are
				default:
					lines = append(lines, prefix+c.name+args[c.name])
				}
			}
		}
	}
	visit("", operationalCommands)
	terminal.columns = 80
	s.welcome(context.Background(), api.Session{})
	for _, l := range strings.Split(out.String(), "\n") {
		if width(l) > 80 {
			t.Errorf("greeting: %d columns: %s", width(l), l)
		}
	}
	if got := run(80, "show bgp | match Transit"); !strings.Contains(got, longAddress) || !strings.Contains(got, longText) {
		t.Errorf("match does not search whole lines:\n%s", got)
	}
	for _, line := range lines {
		got := run(80, line)
		if testing.Verbose() {
			t.Logf("%s\n%s", line, got)
		}
		for _, l := range strings.Split(got, "\n") {
			if width(l) > 80 && (width(l) > 98 || !strings.Contains(l, longAddress+"/128  BGP       "+longAddress)) { // two addresses are never cut
				t.Errorf("%s: %d columns: %s", line, width(l), l)
			}
		}
		if wide := run(400, line); strings.Contains(wide, "…") {
			t.Errorf("%s: something is missing on a wide terminal:\n%s", line, wide)
		}
	}
	for line, last := range map[string]string{"show route": "  Age  ", "show bgp": "  IPv6  ", "show interfaces": "  MTU\n", "monitor interfaces": "  pps out  ", "show dhcp": "  Server  "} {
		if !strings.Contains(run(400, line), last) || strings.Contains(run(80, line), last) {
			t.Errorf("%s: column %q must be there if there is room, and only then", line, last)
		}
	}
	for _, line := range []string{"show route", "show bgp", "show bgp summary", "show neighbors", "show mac-addresses", "show interfaces addresses", "show route checks", "show nat translations", "show dhcp"} {
		if got := run(80, line); !strings.Contains(got, longAddress) {
			t.Errorf("%s: the address is cut:\n%s", line, got)
		}
	}
	// Each line behind a match says what it is about.
	for line, want := range map[string]string{"show route | match fe80::1": longAddress + "/128", "show nat translations | match tcp": " as ["} {
		if got := run(80, line); !strings.Contains(got, want) {
			t.Errorf("%s: no %s in:\n%s", line, want, got)
		}
	}
	if len(lines) < 40 {
		t.Errorf("only %d commands", len(lines))
	}
}

func TestHop(t *testing.T) {
	for text, want := range map[string][2]string{
		"192.0.2.1 on eth0":          {"192.0.2.1", "eth0"},
		"192.0.2.1 on eth0 weight 2": {"192.0.2.1 weight 2", "eth0"},
		"192.0.2.1 on eth0 weight 1": {"192.0.2.1", "eth0"},
		"fe80::1 on eth0 onlink":     {"fe80::1%eth0 onlink", "eth0"},
		"dev wg0":                    {"direct", "wg0"},
		"blackhole":                  {"blackhole", ""},
	} {
		if gateway, device := hop(text); gateway != want[0] || device != want[1] {
			t.Errorf("%s: %q, %q", text, gateway, device)
		}
	}
}

// TestNarrowPath: names and the reason why a path ends matter more than statistics.
func TestNarrowPath(t *testing.T) {
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1")
	p := &path{hosts: map[netip.Addr]api.Host{a: {Address: a, Name: "core1.example.net", AS: "64500"}}, target: "203.0.113.1", rounds: 1}
	p.path.Add(probe.Result{Round: 1, Hop: 1, Kind: probe.Exceeded, From: a, RTT: 1})
	p.path.Add(probe.Result{Round: 1, Hop: 2, Kind: probe.Unreachable, From: b, RTT: 2, Detail: "filtered"})
	var out strings.Builder
	s := &Shell{Out: &out, plain: true, screen: &screen{Terminal: newConsole()}}
	s.printPath(p, true)
	for _, want := range []string{"core1.example.net", "64500", "Hop 2: filtered\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in:\n%s", want, out.String())
		}
	}
}

// TestUnreachedTarget: a router that says that it cannot deliver is not the target.
func TestUnreachedTarget(t *testing.T) {
	router, target := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("198.51.100.1")
	trace := func(from netip.Addr) (*path, string) {
		p := &path{hosts: map[netip.Addr]api.Host{}}
		_ = p.add(api.ProbeEvent{Target: &target})
		_ = p.add(api.ProbeEvent{Result: &probe.Result{Round: 1, Hop: 1, Kind: probe.Exceeded, From: router, RTT: 1}})
		_ = p.add(api.ProbeEvent{Result: &probe.Result{Round: 1, Hop: 2, Kind: probe.Unreachable, From: from, RTT: 2, Detail: "host unreachable"}})
		var out strings.Builder
		(&Shell{Out: &out}).printPath(p, false)
		return p, out.String()
	}
	p, out := trace(router)
	if p.path.Reached() || !strings.Contains(out, "2  192.0.2.1            100%") || !strings.Contains(out, "Hop 2: host unreachable\n198.51.100.1 has not answered.\n") {
		t.Errorf("got:\n%s", out)
	}
	if p, out = trace(target); !p.path.Reached() || !strings.Contains(out, "100%") || strings.Contains(out, "has not answered") {
		t.Errorf("the target itself refuses, got:\n%s", out)
	}
}
