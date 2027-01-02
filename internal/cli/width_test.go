package cli

import (
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/backup"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/certs"
	"github.com/routedbits/axion/internal/cpu"
	"github.com/routedbits/axion/internal/dhcp"
	"github.com/routedbits/axion/internal/dhcprelay"
	"github.com/routedbits/axion/internal/dns"
	"github.com/routedbits/axion/internal/dyndns"
	"github.com/routedbits/axion/internal/features/firewall"
	"github.com/routedbits/axion/internal/features/nat"
	nat64feature "github.com/routedbits/axion/internal/features/nat64"
	"github.com/routedbits/axion/internal/gateway"
	"github.com/routedbits/axion/internal/health"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/lldp"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/nat64"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/packages"
	"github.com/routedbits/axion/internal/probe"
)

const (
	longAddress = "2001:db8:1234:5678:9abc:def0:1234:5678"
	longText    = "Transit from the north, circuit 4711-ABC, call +49 30 1234567 before any work on it"
	longName    = "a-name-that-somebody-has-chosen-without-a-thought-for-terminals"
)

// harsh is what a router says where everything is as long as it can be.
func harsh() map[string]any {
	const many, instance, key = uint64(1e15), "CUSTOMER-AB", "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG="
	a, old, now := netip.MustParseAddr(longAddress), time.Now().Add(-1000*time.Hour), time.Now()
	sum, end := strings.Repeat("0123abcd", 8), nat.End{Address: a, Port: 65535}
	link := func(name string) api.Interface {
		return api.Interface{Link: netif.Link{Name: name, Kind: netif.Ethernet, Up: true, Carrier: true, MTU: 9216, MAC: "02:00:00:00:00:01", Instance: instance,
			Addresses: []netip.Prefix{netip.PrefixFrom(a, 64)}, LastChange: old,
			Shaping:  &netif.Shaping{Rate: 1e11, Dropped: many, Classes: []netif.ShapingClass{{Name: longName, Guaranteed: 85e9, Maximum: 1e11, Packets: many, Bytes: 1 << 55, Dropped: many, Queued: 4 << 20}}},
			Counters: netif.Counters{RxBytes: many, TxBytes: many, RxErrors: 12345, RxCRC: many, RxLength: many, TxDropped: 1234567, TxCarrier: many, TxAborted: many},
			Hardware: &netif.Hardware{Slot: "0000:00:03.0", Driver: "mlx5_core", PermanentMAC: "52:54:00:00:00:01", LinkMode: netif.LinkMode{Speed: 100000, Duplex: "full"}},
			Rates:    &netif.Rates{Seconds: 30, RxBits: 123.45e9, TxBits: 999.99e6, RxPackets: 12345678, TxPackets: 1}}, Description: longText}
	}
	family := func(name string) *bird.Family {
		return &bird.Family{Name: name, Imported: 1234567, Filtered: 123, Active: 1234567, Exported: 1234567, Limit: 2000000, UpdatesReceived: 123456789, UpdatesSent: 123456789, WithdrawsReceived: 123456789, WithdrawsSent: 123456789,
			Changes: []*bird.Changes{{Name: "import withdraws", Received: 123456789, Rejected: 1234567, Filtered: 1234567, Ignored: 1234567, Limited: 1234567, Accepted: 123456789}}}
	}
	up := &bird.Session{Instance: instance, Neighbor: longAddress, PeerAS: 4200000001, LocalAS: 4200000002, State: established, Since: old.UTC().Format(time.RFC3339), Description: longText,
		Families: []*bird.Family{family("inet"), family("inet6")}, LocalAddress: longAddress, Other: []string{longText, longText}, Capabilities: []*bird.Capability{{Name: "Long-lived graceful restart", Details: []string{"inet 3600"}}}}
	down := *up
	down.Instance, down.State, down.LastError, down.Families = "", "OpenConfirm", longText, nil
	path := strings.Repeat("4200000001 ", 12) + "64496"
	best := &bird.Route{Prefix: longAddress + "/128", Active: true, Type: "unicast", Protocol: "BGP", Preference: 100, NextHops: []string{longAddress + " on eth10.4094", "fe80::1 on eth0"}, Age: old.UTC().Format(time.RFC3339),
		LocalPref: "4294967295", MED: "4294967295", ASPath: path, Origin: "IGP", From: longAddress, BGPNextHop: longAddress, Communities: strings.Repeat("65535:65281 ", 20), Other: []string{longText}}
	other := *best
	other.Prefix, other.NextHops, other.Active = "10.0.0.0/8", []string{"192.0.2.1 on eth0"}, false
	version := dns.Version{Time: old, User: "automation-of-the-network-operations", SHA256: sum, Size: 12345678, Edited: []string{"www.example.net. AAAA", "mail.example.net. MX"}}
	zone := dns.ZoneStatus{Name: longZone, Contents: &version, Problem: longText, Signed: true, SignaturesUntil: now,
		Keys: []dns.KeyStatus{{Name: longZone, Role: "KSK", Algorithm: "ECDSAP256SHA256", Tag: 65535, Signs: true, DS: longZone + ". DS 65535 13 2 " + sum}}}
	manifest := &image.Manifest{Version: "1.12.3-rc.4", Built: old, FileSHA256: sum}
	return map[string]any{
		"/v1/interfaces":       []api.Interface{link("eth0"), link("eth10.4094")},
		"/v1/neighbors":        []netif.Neighbor{{Address: a, MAC: "02:00:00:00:00:02", Interface: "eth10.4094", Instance: instance, State: "unreachable"}, {Address: netip.MustParseAddr("192.0.2.9"), Interface: "eth0", State: "failed"}},
		"/v1/mac-addresses":    []netif.LearnedMAC{{MAC: "02:00:00:00:00:02", Interface: "vxlan9999.9999", Bridge: "bridge9999", Remote: a}},
		"/v1/bgp/sessions":     []*bird.Session{up, &down},
		"/v1/routes":           api.Routes{Page: bird.Page{Routes: []*bird.Route{best, &other}, Truncated: true, Total: 1105498}},
		"/v1/routes/summary":   bird.Summary{Memory: 1 << 30, Tables: []*bird.Table{{Instance: instance, Family: "inet6", Networks: many, Routes: many, Installed: many}, {Family: "inet"}}},
		"/v1/routes/checks":    []gateway.Status{{Check: gateway.Check{Address: a, Interface: "eth10.4094", Instance: instance}, RTT: 1234.56, Lost: 123456, Sent: 12345678, Since: old}},
		"/v1/rpki/prefixes":    api.Origins{Prefixes: []*bird.Origin{{Prefix: longAddress + "/128", MaxLength: 128, AS: 4200000001, Servers: []string{longName, "cache2"}}}, Truncated: true},
		"/v1/dhcp":             []dhcp.Lease{{Interface: "eth10.4094", Instance: instance, Address: netip.PrefixFrom(a, 128), Server: longAddress, Expires: now.Add(time.Hour), Routes: []dhcp.Route{{Destination: netip.MustParsePrefix("::/0"), Gateway: a}}, DNS: []netip.Addr{a, a}}},
		"/v1/dhcp/relay":       []dhcprelay.Status{{Interface: "eth10.4094", Family: "inet6", Instance: instance, Servers: []netip.Addr{a, a}, Requests: many, Replies: many, Dropped: many, Failed: many}},
		"/v1/nat/rules":        []nat.Rule{{Direction: nat.Source, Name: longName, Connections: many}},
		"/v1/nat64":            nat64feature.State{Enabled: true, Prefix: "2001:db8:ffff:ffff:ff:ffff::/96", Address: "255.255.255.255/16", Ports: "10000-60000", Instance: instance, Outside: instance, Sessions: 65535, Status: nat64.Status{Clients: 100000, Limit: 100000, Largest: 100000, Share: 100000, Unsupported: many, Full: many, Crowded: many, Unknown: many}, Refused: nat64feature.Refused{Sources: many, Destinations: many, Excess: many, Unsolicited: many}},
		"/v1/nat64/clients":    []nat64.Client{{Address: a, Inside: netip.MustParseAddr("247.255.255.255"), Idle: 7440}},
		"/v1/nat/translations": api.Translations{Translations: []nat.Translation{{Protocol: "tcp", Source: end, Destination: end, NewSource: &end, NewDestination: &end, State: "established", Expires: 431999}}, Truncated: true},
		"/v1/firewall/filters": []firewall.Filter{{Name: firewall.SourceCheck, Terms: []firewall.Term{{Name: "eth1000.4094/inet6", Action: "discard", Packets: many, Bytes: 1 << 55}}}, {Name: firewall.ControlPlane, Terms: []firewall.Term{{Name: "management", Action: "discard", Limit: 10000000, PerSource: true, Packets: many, Bytes: 1 << 55}}},
			{Name: longName, Places: []string{"input", "forward", "output"}, Terms: []firewall.Term{{Name: longName, Action: "reject", Limit: 10000000, PerSource: true, Log: true, Packets: many, Bytes: 1 << 55, MaximumRate: 100e9, ExcessPackets: many, ExcessBytes: 1 << 55}}}},
		"/v1/lldp/neighbors":                    []lldp.Neighbor{{Interface: "eth10", Chassis: "x", Port: strings.Repeat("p", 250), System: strings.Repeat("s", 250), PortDescription: longText, Description: longText, Addresses: []netip.Addr{a}, Since: old, Expires: now.Add(time.Hour)}},
		"/v1/dns":                               dns.Status{Servers: []dns.ServerStatus{{Name: "ns1", Instance: instance, State: dns.Answering, Since: old, Problem: longText, Addresses: []netip.Addr{a, a}, ServiceAddresses: []netip.Addr{}, Zones: []dns.ZoneStatus{zone}}}, Unused: []dns.Stored{{Server: longName, Zone: longZone}}},
		"/v1/dns/zones/ns1/example.net/history": []dns.Version{version},
		"/v1/wireguard":                         []netif.TunnelStatus{{Name: "wg0", PublicKey: key, ListenPort: 51820, Instance: instance, Sources: []netif.TunnelSource{{Address: a, Missing: true}}, Peers: []netif.PeerStatus{{PublicKey: key, Endpoint: end.String(), AllowedIPs: []netip.Prefix{netip.PrefixFrom(a, 128), netip.PrefixFrom(a, 127)}, RxBytes: 1 << 50, TxBytes: 1 << 50, LastHandshake: old}}}, {Name: "wg1", PublicKey: key}},
		"/v1/users":                             []auth.Login{{ID: 1234567, User: "automation-of-the-noc", Class: "super-user", Origin: auth.Origin{Service: "console", From: end.String()}, Since: old, LastUsed: old, Own: true}, {User: "root"}},
		"/v1/system/lockouts":                   []auth.Source{{Source: longAddress, Failures: 1234567, Last: old, Attempt: auth.Attempt{Service: "console", User: longText}, LockedUntil: now}},
		"/v1/system/certificates":               []certs.Status{{Name: longName, Source: certs.SourceACME, Domains: []string{longName + ".example.net", longName + ".example.org"}, Valid: true, Issuer: longText, NotAfter: now, Fingerprint: sum, Error: longText, NextAttempt: now}},
		"/v1/system/certificate-authorities":    []outbound.AuthorityStatus{{Name: longName, Subject: longText, NotBefore: old, NotAfter: now, Fingerprint: sum, OnlyNamed: true}},
		"/v1/system/dynamic-dns":                []dyndns.Status{{Name: longName + ".example.net", Provider: longName, Interface: "eth10.4094", Addresses: []netip.Addr{a, a}, Updated: old, Error: longText, NextAttempt: now}},
		"/v1/system/backup":                     []backup.Status{{Name: longName, URL: "ssh://git@" + longName + ".example.net/routers.git", Branch: longName, Directory: longName, Commit: sum[:40], Pushed: old, Waiting: 2, Error: longText, NextAttempt: now, PublicKey: "ssh-ed25519 " + sum}},
		"/v1/system/software":                   []image.Slot{{Name: "a", Manifest: manifest, Running: true, Default: true, Next: true}, {Name: "b", Error: longText}},
		"/v1/system/packages":                   []packages.Component{{Name: "github.com/example/" + longName, Version: "v0.0.0-20261231235959-0123456789ab", Kind: "module", License: longText, Patched: true}},
		"/v1/system/disks":                      []api.Disk{{Name: "nvme0n1", Size: 1 << 50, Model: longName}},
		"/v1/system/processes":                  []cpu.Process{{PID: 4194304, Name: longName, User: longName, Percent: 99999, Seconds: 1e9, Memory: 1 << 50, Swapped: 1 << 50, Uptime: 1e8}},
		"/v1/services":                          []health.Service{{Name: "dhcp:eth10.4094", PID: 4194304, User: longName, Problem: longText, LastError: longText, Uptime: 1e8, Restarts: 1e6, Memory: 1 << 50, Swapped: 1 << 50, CPU: 1e9, Limit: &health.Limit{Max: 1 << 50, Ends: 1e6}}, {Name: "ntp", Part: true, Healthy: true}},
		"/v1/config/history":                    []api.Commit{{ID: 49, Time: old, User: "automation-of-the-noc", Comment: longText}},
		"/v1/config/lock":                       api.LockStatus{Lock: &api.Lock{User: longName, From: end.String(), Since: old}},
		"/v1/maintenance":                       []maintenance.Status{{Work: maintenance.Work{Since: old, Text: longText}, Sessions: []maintenance.Session{{Target: maintenance.Target{Instance: instance, Neighbor: longAddress}, State: established, Active: 1234567, Advertised: 1234567, Interface: "eth10.4094", Rates: &netif.Rates{RxBits: 999.99e9, TxBits: 999.99e9}}}}},
	}
}

const longZone = "d.c.b.a.8.7.6.5.4.3.2.1.8.b.d.0.1.0.0.2.ip6.arpa"

// detailed are commands with more than a list. Long texts go on below themselves there.
var detailed = []string{"monitor", "monitor interfaces eth0", "show bgp neighbor", "show bmp station", "show dns", "show dns contents", "show dns keys", "show dns zone", "show interfaces offload", "show lldp neighbors detail", "show maintenance", "show nat64",
	"show nat64", "show route detail", "show rpki server", "show sflow", "show speed-test", "show system", "show system clock", "show system cpu", "show system guest-agent", "show system hardware", "show system memory", "show system rollback", "show system version", "show vrrp detail"}

// displays calls do with all commands that display something and end.
func displays(do func(name, line string)) {
	args := map[string]string{"advertised": " neighbor " + longAddress, "received": " neighbor " + longAddress, "filter": " " + longName, "contents": " ns1 example.net", "history": " ns1 example.net", "zone": " ns1 " + longZone}
	var visit func(prefix string, cmds []*command)
	visit = func(prefix string, cmds []*command) {
		for _, c := range cmds {
			visit(prefix+c.name+" ", c.sub)
			switch name := prefix + c.name; {
			case c.run == nil || !strings.HasPrefix(name, "show ") && !strings.HasPrefix(name, "monitor"):
			case slices.Contains([]string{"show metrics", "show configuration", "show firewall rules", "show log", "monitor log", "monitor traffic"}, name): // as they are
			default:
				do(name, name+args[c.name])
			}
		}
	}
	visit("", operationalCommands)
}

// TestWidth runs all commands on terminals of different widths, and into a pipe. Each entry
// of a list has one line, and a line is only longer than the terminal if nothing of it may be cut.
func TestWidth(t *testing.T) {
	data := harsh()
	runs := map[int]func(string) string{}
	for _, columns := range []int{20, 80, 120, 200, 0} {
		runs[columns] = answers(t, columns, data)
	}
	check := func(name, line string) {
		narrow, pipe := runs[20](line), runs[0](line)
		if strings.Contains(pipe, "…") {
			t.Errorf("%s: something is missing in a pipe:\n%s", line, pipe)
		}
		for _, columns := range []int{80, 120, 200} {
			got := runs[columns](line)
			if testing.Verbose() {
				t.Logf("%s, %d columns\n%s", line, columns, got)
			}
			for l := range strings.Lines(got) {
				if width(strings.TrimRight(l, "\n")) > columns && !strings.Contains(narrow, l) {
					t.Errorf("%s: %d columns instead of %d: %s", line, width(l)-1, columns, l)
				}
			}
			if a, b := strings.Count(got, "\n"), strings.Count(pipe, "\n"); a != b && !slices.Contains(detailed, name) {
				t.Errorf("%s: %d lines with %d columns, but %d in a pipe:\n%s", line, a, columns, b, got)
			}
		}
	}
	n := 0
	displays(func(name, line string) { n++; check(name, line) })
	if n < 60 {
		t.Errorf("only %d commands", n)
	}
	check("monitor interfaces eth0", "monitor interfaces eth0")
	check("show route detail", "show route detail")
	check("show bgp neighbor", "show bgp neighbor "+longAddress+" detail")
	// What a list cuts is in the details of an entry, also on a narrow terminal.
	for line, want := range map[string][]string{
		"show system certificates " + longName:                 {longText, "Next attempt:", " UTC"},
		"show system certificate-authorities " + longName:      {longText, "SHA-256:"},
		"show system dynamic-dns " + longName + ".example.net": {longText, longAddress + " " + longAddress, "Next attempt:"},
		"show system backup " + longName:                       {longText, "ssh-ed25519 0123abcd"},
		"show system software b":                               {longText},
		"show system services dhcp:eth10.4094":                 {longText},
		"show system commit 0":                                 {longText},
		"show dns zone ns1 " + longZone:                        {longText, "www.example.net. AAAA, mail.example.net. MX"},
		"show wireguard wg0":                                   {"no interface has this address", longAddress + "/128 " + longAddress + "/127"},
		"show route detail":                                    {"State: active Age: 41d16h"},
		"show lldp neighbors detail":                           {longText, strings.Repeat("s", 250)},
	} {
		got := strings.Join(strings.Fields(runs[80](line)), " ")
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: no %q in:\n%s", line, w, runs[80](line))
			}
		}
	}
	if got := runs[80]("show bgp | match Transit"); !strings.Contains(got, longAddress) || !strings.Contains(got, longText) {
		t.Errorf("match does not search whole lines:\n%s", got)
	}
}

// TestEmptyLists: a list without entries says so.
func TestEmptyLists(t *testing.T) {
	data := harsh()
	for path, x := range data {
		if v := reflect.ValueOf(x); v.Kind() == reflect.Slice {
			data[path] = reflect.MakeSlice(v.Type(), 0, 0).Interface()
		} else {
			data[path] = reflect.Zero(v.Type()).Interface()
		}
	}
	for _, path := range []string{"/v1/routes/connections", "/v1/vrrp", "/v1/bmp/stations", "/v1/router-advertisements", "/v1/pluggables", "/v1/offloads"} {
		data[path] = []any{}
	}
	run := answers(t, 80, data)
	others := []string{"monitor", "show bgp neighbor", "show dns contents", "show dns zone", "show instances", "show nat64", "show sflow", "show speed-test", "show system", "show system clock", "show system cpu", "show system guest-agent", "show system hardware",
		"show system memory", "show system rollback", "show system version", "show firewall control-plane", "show firewall filter", "show firewall source-check", "monitor firewall control-plane", "monitor firewall filter", "monitor firewall source-check"}
	displays(func(name, line string) {
		if !slices.Contains(others, name) && !strings.HasSuffix(run(line), "None.\n") {
			t.Errorf("%s:\n%s", line, run(line))
		}
	})
}

func TestHop(t *testing.T) {
	for text, want := range map[string][2]string{
		"192.0.2.1 on eth0":          {"192.0.2.1", "eth0"},
		"192.0.2.1 on eth0 weight 2": {"192.0.2.1 weight 2", "eth0"},
		"192.0.2.1 on eth0 weight 1": {"192.0.2.1", "eth0"},
		"fe80::1 on eth0 onlink":     {"fe80::1%eth0 onlink", "eth0"},
		"dev wg0":                    {"direct", "wg0"},
		"discard":                    {"discard", ""},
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
	for _, want := range []string{"core1.example.net  ", "100%    -  filtered\n"} {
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
	if p.path.Reached() || !strings.Contains(out, "2  192.0.2.1  -     -   100% ") || !strings.Contains(out, "  host unreachable\n198.51.100.1 has not answered.\n") {
		t.Errorf("got:\n%s", out)
	}
	if p, out = trace(target); !p.path.Reached() || !strings.Contains(out, "100%") || strings.Contains(out, "has not answered") {
		t.Errorf("the target itself refuses, got:\n%s", out)
	}
}

// TestDetailLayout: whatever has details shows them in the same way. Its name is the title, the
// state comes first and the last error last, and all texts of a block start in the same column.
func TestDetailLayout(t *testing.T) {
	run := answers(t, 0, harsh())
	fact := regexp.MustCompile(`^ *([A-Za-z0-9][^:]*:)( +)\S`)
	stateless := []string{"show interfaces offload", "show lldp neighbors detail", "show maintenance", "show system commit 0", "show system hardware", "show system version"}
	// What exists only once has no title. Its first fact is the state, if it has one.
	summaries := map[string]string{"show nat64": "Prefix:", "show sflow": "Agent address:", "show speed-test": "State:", "show system clock": "Time:", "show system guest-agent": "Machine:", "show system memory": "Available:", "show system version": "Axion:"}
	// Collectors and tests that are over have no state.
	parts := regexp.MustCompile(`^Collector | UTC from `)
	lines := append([]string{"show bgp neighbor " + longAddress, "show bgp neighbor " + longAddress + " detail", "show bmp station", "show dns", "show dns keys", "show dns zone ns1 " + longZone, "show interfaces eth0",
		"show interfaces eth0 pluggables", "show route detail", "show rpki server", "show sflow", "show speed-test", "show system backup " + longName, "show system certificate-authorities " + longName, "show system certificates " + longName,
		"show system clock", "show system dynamic-dns " + longName + ".example.net", "show system guest-agent", "show system memory", "show system services dhcp:eth10.4094", "show system software b", "show vrrp detail", "show wireguard wg0"}, stateless...)
	for _, line := range lines {
		out := run(line)
		facts, start, title, last := 0, 0, "", ""
		for l := range strings.Lines(out) {
			m := fact.FindStringSubmatch(l)
			if m == nil {
				title, start, last = strings.TrimRight(l, "\n"), 0, ""
				continue
			}
			facts++
			switch {
			case start > 0:
			case title == "" && (facts > 1 || m[1] != summaries[line]):
				t.Errorf("%s: no title above %q:\n%s", line, l, out)
			case title != "" && title[0] != ' ' && m[1] != "State:" && !slices.Contains(stateless, line) && !parts.MatchString(title):
				t.Errorf("%s: no state below %q:\n%s", line, title, out)
			}
			if at := len(m[0]); len(m[2]) < gap || start > 0 && at != start {
				t.Errorf("%s: %q is not aligned:\n%s", line, l, out)
			}
			if last == "Last error:" {
				t.Errorf("%s: %s behind the last error:\n%s", line, m[1], out)
			}
			title, start, last = "", len(m[0]), m[1]
		}
		if facts == 0 {
			t.Errorf("%s: no facts:\n%s", line, out)
		}
	}
}
