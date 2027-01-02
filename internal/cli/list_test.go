package cli

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/backup"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/certs"
	"github.com/routedbits/axion/internal/dhcp"
	"github.com/routedbits/axion/internal/dns"
	"github.com/routedbits/axion/internal/dyndns"
	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/gateway"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/lldp"
	"github.com/routedbits/axion/internal/memguard"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/vrrp"
)

// atWidths returns a function that runs a command on a terminal, or in a pipe without columns.
func atWidths(t *testing.T, data map[string]any) func(columns int, line string) string {
	return func(columns int, line string) string {
		t.Helper()
		return answers(t, columns, data)(line)
	}
}

// before is a time. Tests that compare how long ago it is use whole hours, which stay the same
// for a minute, however slow the machine is.
func before(d time.Duration) string { return time.Now().Add(-d).UTC().Format(time.RFC3339) }

const otherAddress = "2001:db8:ffff:eeee:dddd:cccc:bbbb:aaaa"

// harshSessions are not in order. Only some have much to say.
func harshSessions(instance string) []*bird.Session {
	full := func(n uint64) []*bird.Family {
		return []*bird.Family{{Name: "inet", Imported: n}, {Name: "inet6", Imported: n / 4}}
	}
	return []*bird.Session{
		{Neighbor: longAddress, Instance: instance, PeerAS: 4200000001, State: established, Since: before(1000 * time.Hour), Description: longText, Families: full(1234567)},
		{Neighbor: "198.51.100.0/24", State: "Passive", Since: before(2 * time.Hour), Description: "Customers"},
		{Neighbor: "192.0.2.10", PeerAS: 64497, State: "OpenConfirm", Since: before(25 * time.Hour), LastError: longText},
		{Neighbor: "192.0.2.9", PeerAS: 64496, State: established, Since: before(3 * time.Second), Description: "Peer", Families: []*bird.Family{{Name: "inet"}}},
		{Neighbor: "192.0.2.11", PeerAS: 64498, State: "Down", Disabled: true, Since: before(51 * 24 * time.Hour), Families: full(0)},
	}
}

func harshInterfaces() []api.Interface {
	busy := netif.Link{Name: "eth10.4094", Instance: "CUSTOMER-AB", Up: true, Carrier: true, MTU: 9216, LastChange: time.Now().Add(-1000 * time.Hour),
		Rates: &netif.Rates{Seconds: 30, RxBits: 123.45e9, TxBits: 999.99e6}, Counters: netif.Counters{RxErrors: 1234567890, TxErrors: 1, TxDropped: 1234567890},
		Hardware: &netif.Hardware{LinkMode: netif.LinkMode{Speed: 100000, Duplex: "full"}}}
	return []api.Interface{{Link: netif.Link{Name: "eth0", Up: true, MTU: 1500, LastChange: time.Now().Add(-25 * time.Hour)}, Description: "Customer 4711"},
		{Link: busy, Description: longText}, {Link: netif.Link{Name: "wg0", MTU: 1420, LastChange: time.Now()}}}
}

func harshRoutes() api.Routes {
	r := func(prefix string, active bool, path string, hops ...string) *bird.Route {
		return &bird.Route{Prefix: prefix, Active: active, Type: "unicast", Protocol: "BGP", NextHops: hops, Age: before(1000 * time.Hour), ASPath: path, Origin: "IGP", RPKI: "valid"}
	}
	long := strings.Repeat("4200000001 ", 12) + "64496"
	l := []*bird.Route{r("2000::/3", true, "64496", "fe80::5054:ff:fe12:3456 on eth10.4094"),
		r("2001:db8:1::/48", true, long, "2001:db8::1 on eth0 weight 1", "2001:db8::2 on eth1 weight 1"), r("2001:db8:1::/48", false, "", "2001:db8::3 on eth0"),
		{Prefix: "2001:db8:2::/48", Active: true, Type: "blackhole", Protocol: "static"}, r(longAddress+"/128", true, long, otherAddress+" on eth10.4094")}
	return api.Routes{Page: bird.Page{Routes: l, Total: len(l)}}
}

// TestLists: each entry has one line that is complete, whatever the terminal, and lines
// are only longer than it if what may not be cut is.
func TestLists(t *testing.T) {
	show := atWidths(t, map[string]any{"/v1/bgp/sessions": harshSessions("CUSTOMER-AB"), "/v1/interfaces": harshInterfaces(), "/v1/routes": harshRoutes(),
		"/v1/routes/summary": bird.Summary{Tables: []*bird.Table{}}})
	sessions := [][]string{{"192.0.2.9", "default", "64496", "Established"}, {"192.0.2.10", "default", "64497", "OpenConfirm"}, {"192.0.2.11", "default", "64498", "Disabled"},
		{"198.51.100.0/24", "default", "-", "Passive"}, {longAddress, "CUSTOMER-AB", "4200000001", "Established"}}
	for _, x := range []struct {
		command string
		skip    int        // lines in front of the list
		lines   [][]string // what is always there, in this order
		least   int        // columns that this needs
	}{
		{"show bgp", 0, sessions, 0},
		{"show bgp summary", 2, sessions, 0},
		{"show interfaces", 0, [][]string{{"eth0", "default", "down"}, {"eth10.4094", "CUSTOMER-AB", "up"}, {"wg0", "default", "disabled"}}, 0},
		{"show route inet6", 0, [][]string{{"*", "2000::/3", "BGP", "fe80::5054:ff:fe12:3456%eth10.4094"}, {"*", "2001:db8:1::/48", "BGP", "2001:db8::1"},
			{"*", "2001:db8:1::/48", "BGP", "2001:db8::2"}, {"2001:db8:1::/48", "BGP", "2001:db8::3"}, {"*", "2001:db8:2::/48", "static", "blackhole"},
			{"*", longAddress + "/128", "BGP", otherAddress}}, 2 + 42 + gap + 8 + gap + 38},
	} {
		for _, columns := range []int{80, 120, 200, 0} {
			got := show(columns, x.command)
			if testing.Verbose() {
				t.Logf("%s, %d columns\n%s", x.command, columns, got)
			}
			lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")[x.skip:]
			if len(lines) != len(x.lines)+1 {
				t.Errorf("%s, %d columns: %d lines for %d entries:\n%s", x.command, columns, len(lines)-1, len(x.lines), got)
				continue
			}
			for i, want := range x.lines {
				if have := strings.Fields(lines[i+1]); len(have) < len(want) || fmt.Sprint(have[:len(want)]) != fmt.Sprint(want) {
					t.Errorf("%s, %d columns: %s\nwant %s", x.command, columns, lines[i+1], want)
				}
			}
			for _, l := range lines {
				if columns > 0 && width(l) > max(columns, x.least) {
					t.Errorf("%s: %d columns instead of %d: %s", x.command, width(l), columns, l)
				}
			}
			if columns == 0 && strings.Contains(got, "…") {
				t.Errorf("%s is shortened in a pipe:\n%s", x.command, got)
			}
		}
	}
}

// TestListOrder: what is left out first, and how texts are shortened.
func TestListOrder(t *testing.T) {
	show := atWidths(t, map[string]any{"/v1/bgp/sessions": harshSessions(""), "/v1/interfaces": harshInterfaces(), "/v1/routes": harshRoutes()})
	heading := func(columns int, line string) string {
		first, _, _ := strings.Cut(show(columns, line), "\n")
		return strings.Join(strings.Fields(first), " ")
	}
	for _, x := range []struct {
		columns       int
		command, want string
	}{
		{0, "show bgp", "Neighbor AS State For IPv4 IPv6 Description"},
		{120, "show bgp", "Neighbor AS State For Description"},
		{80, "show bgp", "Neighbor AS State Description"}, // next to the longest address, there is no room for both
		{0, "show interfaces", "Interface Instance State Description For Input Output Errors Drops Speed MTU"},
		{130, "show interfaces", "Interface Instance State Description For Errors Drops"},
		{80, "show interfaces", "Interface Instance State Description For"},
		{0, "show route", "Prefix Protocol Next hop Interface Age RPKI AS path"},
		{200, "show route", "Prefix Protocol Next hop Interface Age RPKI AS path"},
		{120, "show route", "Prefix Protocol Next hop Interface Age"},
		{80, "show route", "Prefix Protocol Next hop"},
	} {
		if got := heading(x.columns, x.command); got != x.want {
			t.Errorf("%s, %d columns: %s, want %s", x.command, x.columns, got, x.want)
		}
	}
	for text, line := range map[string]string{
		" 41d16h  Transit from the north, circuit 4711-ABC, call…\n": show(120, "show bgp"),
		" 1d1h    -\n":                     show(120, "show bgp"),
		"  1,234,567  308,641  Transit":    show(0, "show bgp"),
		"  1,234,567,891  1,234,567,890  ": show(0, "show interfaces"),
		" 4200000001 4200000001 …\n":       show(200, "show route"),
	} {
		if !strings.Contains(line, text) {
			t.Errorf("no %q in:\n%s", text, line)
		}
	}
	// What was left out for something that goes as well comes back.
	show = atWidths(t, map[string]any{"/v1/bgp/sessions": harshSessions("CUSTOMER-AB")})
	for columns, want := range map[int]string{83: "Neighbor Instance AS State", 84: "Neighbor Instance AS State For", 89: "Neighbor Instance AS State For", 90: "Neighbor Instance AS State Description"} {
		if got := heading(columns, "show bgp"); got != want {
			t.Errorf("%d columns: %s, want %s", columns, got, want)
		}
	}
	// Numbers take the place of a description beyond 40 columns, and the time beyond 20.
	s := harshSessions("")
	s[0].Neighbor = "2001:db8::1"
	show = atWidths(t, map[string]any{"/v1/bgp/sessions": s})
	for columns, want := range map[int]string{
		110: "  41d16h  1,234,567  308,641  Transit from the north, circuit 4711-AB…\n",
		109: "  41d16h  Transit from the north, circuit 4711-ABC, call +49 30 1234…\n",
		80:  "  41d16h  Transit from the north, circu…\n", 70: "  41d16h  Transit from the no…\n", 69: "  Established  Transit from the north, ci…\n"} {
		if got := show(columns, "show bgp"); !strings.Contains(got, want) {
			t.Errorf("%d columns: no %q in:\n%s", columns, want, got)
		}
	}
}

// TestStoppedSession: a session that the router has stopped needs attention, other than one
// that somebody has switched off.
func TestStoppedSession(t *testing.T) {
	const reason = "Automatic shutdown: Route limit exceeded"
	l := []*bird.Session{{Neighbor: "192.0.2.1", PeerAS: 64496, State: "Down", LastError: reason, Since: before(time.Hour)},
		{Neighbor: "192.0.2.2", PeerAS: 64497, State: "Down", Disabled: true, Since: before(time.Hour)}, {Neighbor: "192.0.2.3", PeerAS: 64498, State: established, Since: before(time.Hour)}}
	got := atWidths(t, map[string]any{"/v1/bgp/sessions": l})(80, "show bgp")
	if !strings.Contains(got, "192.0.2.1  64496  Down  ") || !strings.Contains(got, "192.0.2.2  64497  Disabled  ") {
		t.Errorf("got:\n%s", got)
	}
	d := dashboard{sessions: l}
	if p := strings.Join(d.problems(), "\n"); p != "BGP 192.0.2.1 (AS 64496) is in state Down for 1h: "+reason {
		t.Errorf("problems:\n%s", p)
	}
	if _, _, up, all := d.counts(); up != 1 || all != 2 {
		t.Errorf("%d of %d sessions", up, all)
	}
}

// TestKeptRoutes: graceful restart keeps the routes of a neighbor that is gone. Sessions with
// one neighbor are ordered by instance.
func TestKeptRoutes(t *testing.T) {
	l := []*bird.Session{{Neighbor: "192.0.2.1", Instance: "red", State: "Active", Families: []*bird.Family{{Name: "inet", Imported: 1234}, {Name: "inet6"}}},
		{Neighbor: "192.0.2.1", Instance: "blue", State: established}, {Neighbor: "192.0.2.1", State: established}}
	lines := strings.Split(atWidths(t, map[string]any{"/v1/bgp/sessions": l})(120, "show bgp"), "\n")
	for i, want := range []string{"192.0.2.1 default ", "192.0.2.1 blue ", "192.0.2.1 red - Active - 1,234 - -"} {
		if got := strings.Join(strings.Fields(lines[i+1]), " "); !strings.HasPrefix(got, want) {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// TestLiveSessions: what is wrong does not move the lines of others.
func TestLiveSessions(t *testing.T) {
	out := atWidths(t, map[string]any{"/v1/bgp/sessions": harshSessions("")})(120, "monitor bgp")
	at := -1
	for _, a := range []string{"\n192.0.2.9 ", "\n192.0.2.10 ", "\n192.0.2.11 ", "\n198.51.100.0/24 ", "\n" + longAddress} {
		i := strings.Index(out, a)
		if i <= at {
			t.Errorf("%q is not in order:\n%s", a, out)
		}
		at = i
	}
}

// TestCutLists: a list that is not complete says so.
func TestCutLists(t *testing.T) {
	show := atWidths(t, harsh())
	for line, want := range map[string]string{"show route": "\n2 of 1,105,498 routes are shown.\n", "show nat translations": "\nOnly 1 translations are shown.\n", "show rpki prefixes": "\nOnly 1 prefixes are shown.\n"} {
		if got := show(80, line); !strings.HasSuffix(got, want) {
			t.Errorf("%s: no %q in:\n%s", line, want, got)
		}
	}
}

// TestUnknownTimes: what has never happened was neither in 1970 nor in the year 1.
func TestUnknownTimes(t *testing.T) {
	for _, never := range []time.Time{{}, time.Unix(0, 0)} {
		show := atWidths(t, map[string]any{
			"/v1/system/backup":      []backup.Status{{Name: "repo", Pushed: never, NextAttempt: never}},
			"/v1/system/software":    []image.Slot{{Name: "a", Manifest: &image.Manifest{Version: "1.0", Built: never}}},
			"/v1/system/lockouts":    []auth.Source{{Source: "192.0.2.1", Last: never, LockedUntil: never}},
			"/v1/system/dynamic-dns": []dyndns.Status{{Name: "r1", Updated: never}},
			"/v1/users":              []auth.Login{{User: "jo", Since: never, LastUsed: never}},
			"/v1/dhcp":               []dhcp.Lease{{Interface: "eth0", Expires: never}},
			"/v1/lldp/neighbors":     []lldp.Neighbor{{Interface: "eth0", Since: never, Expires: never}},
			"/v1/wireguard":          []netif.TunnelStatus{{Name: "wg0", Peers: []netif.PeerStatus{{PublicKey: "A", LastHandshake: never}}}},
			"/v1/routes/checks":      []gateway.Status{{Since: never}},
			"/v1/vrrp":               []vrrp.Status{{Interface: "eth0", Since: never}},
			"/v1/config/lock":        api.LockStatus{Lock: &api.Lock{User: "jo", Since: never}},
			"/v1/interfaces":         []api.Interface{{Link: netif.Link{Name: "eth0", Up: true, LastChange: never}}},
			"/v1/pluggables":         []netif.Pluggable{{Interface: "eth0", ReadAt: never}},
		})
		for _, line := range []string{"show system backup", "show system backup repo", "show system software", "show system software a", "show system lockout", "show system dynamic-dns", "show users", "show dhcp", "show lldp neighbors", "show lldp neighbors detail", "show wireguard", "show wireguard wg0",
			"show route checks", "show vrrp", "show vrrp detail", "show system configuration-lock", "show interfaces", "show interfaces eth0", "show interfaces eth0 pluggables", "monitor interfaces"} {
			if got := show(0, line); regexp.MustCompile(`1970|0001|\d{5}d| 0s|- ago`).MatchString(got) {
				t.Errorf("%s:\n%s", line, got)
			}
		}
	}
}

// TestModules has a line for each module, and the readings of one below it.
func TestModules(t *testing.T) {
	limits := &netif.Limits{LowAlarm: -20, LowWarning: -18, HighWarning: 1, HighAlarm: 3}
	lane := func(rx float64) netif.Lane {
		return netif.Lane{RxPower: netif.Reading{Value: rx, Limits: limits}, TxPower: netif.Reading{Value: -2.5, Limits: limits}}
	}
	module := netif.Pluggable{Interface: "eth10", ReadAt: time.Now(), Type: "QSFP28", Vendor: "ACME", Part: "LR4", Serial: "S1", Temperature: &netif.Reading{Value: 30}, Lanes: []netif.Lane{lane(-3), lane(-19)}}
	show := atWidths(t, map[string]any{"/v1/interfaces": []api.Interface{{Link: netif.Link{Name: "eth10"}}}, "/v1/pluggables": []netif.Pluggable{module, {Interface: "eth9", Type: "SFP", Vendor: "ACME", Part: "T"}}})
	if got := strings.Join(strings.Fields(show(0, "show interfaces pluggables")), " "); got != "Interface State Type Vendor Part Received Transmitted Temperature Wavelength Serial number eth9 - SFP ACME T - - - - - eth10 warning QSFP28 ACME LR4 -3 -19 dBm -2.5 -2.5 dBm 30 °C - S1" {
		t.Errorf("got %s", got)
	}
	if got := show(80, "show interfaces eth10 pluggables"); !strings.Contains(got, "Received power 2     warning   -19 dBm ") {
		t.Errorf("got %s", got)
	}
}

// TestDamagedZone: a zone that is answered from older contents is not like any other.
func TestDamagedZone(t *testing.T) {
	old := dns.Version{Time: time.Now().Add(-2 * time.Hour), SHA256: "0123"}
	edited := old
	edited.Edited = []string{"www.example.net. A"}
	for want, z := range map[string]dns.ZoneStatus{
		"loaded": {Contents: &old, Loaded: true}, "loaded, old contents": {Contents: &old, Loaded: true, Problem: longText},
		"edited": {Contents: &edited, Loaded: true}, "edited, old contents": {Contents: &edited, Loaded: true, Problem: longText},
		"old contents": {Contents: &old, Problem: longText}, "no contents": {Problem: longText},
	} {
		z.Name = "example.net"
		got := atWidths(t, map[string]any{"/v1/dns": dns.Status{Servers: []dns.ServerStatus{{Name: "ns1", State: dns.Answering, Zones: []dns.ZoneStatus{z}}}}})(0, "show dns")
		if !strings.Contains(got, "  example.net  "+want+"  ") {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
}

// TestKeysCanBeCopied: what somebody pastes elsewhere has no line breaks.
func TestKeysCanBeCopied(t *testing.T) {
	key := "ssh-ed25519 " + strings.Repeat("A", 68) + " axion"
	got := atWidths(t, map[string]any{"/v1/system/backup": []backup.Status{{Name: "repo", Error: longText, PublicKey: key}}})(60, "show system backup repo")
	if !strings.Contains(got, "  Public key:       "+key+"\n") || !strings.Contains(got, "  Files waiting:    0\n") {
		t.Errorf("got:\n%s", got)
	}
	ds := "example.net. IN DS 55648 13 2 " + strings.Repeat("AB", 32)
	zone := dns.ZoneStatus{Name: "example.net", Signed: true, Keys: []dns.KeyStatus{{Name: "k", DS: ds}}}
	got = atWidths(t, map[string]any{"/v1/dns": dns.Status{Servers: []dns.ServerStatus{{Name: "ns1", Zones: []dns.ZoneStatus{zone}}}}})(60, "show dns keys")
	if !strings.Contains(got, " "+ds+"\n") {
		t.Errorf("got:\n%s", got)
	}
}

// TestLinesOfText: a text with several lines cannot look like other facts.
func TestLinesOfText(t *testing.T) {
	show := atWidths(t, map[string]any{"/v1/config/history": []api.Commit{{ID: 0, User: "jo", Comment: "first\n  User:     root"}}})
	for _, columns := range []int{0, 80} {
		if got := show(columns, "show system commit 0"); !regexp.MustCompile(`\n  Comment:  first\n {12,}User:     root\n`).MatchString(got) {
			t.Errorf("%d columns:\n%s", columns, got)
		}
	}
}

// TestProblemTimes: what needs attention until some time says it in UTC.
func TestProblemTimes(t *testing.T) {
	at := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC).Local()
	d := dashboard{memory: memguard.Status{HeldUntil: at}, info: api.Info{CommitDeadline: at,
		Unused: &engine.Unused{Time: at, Active: at.Add(-time.Hour)}, Failed: &api.FailedVersion{Version: "9.9", Reason: "it is bad"}}}
	want := "BGP and RPKI are stopped until 2027-01-02 03:04:05 UTC because of insufficient memory\n" +
		"the commit of 2027-01-02 03:04:05 UTC cannot be used, that of 2027-01-02 02:04:05 UTC is active\nversion 9.9 was not kept: it is bad\nthe last commit needs confirmation until 2027-01-02 03:04:05 UTC"
	if got := strings.Join(d.problems(), "\n"); got != want {
		t.Errorf("got:\n%s", got)
	}
	if got := unusedCommit(&engine.Unused{}); got != "the newest commit cannot be used, no configuration is active" {
		t.Errorf("got: %s", got)
	}
}

func TestTunnelStates(t *testing.T) {
	missing := []netif.TunnelSource{{Address: netip.MustParseAddr("192.0.2.1"), Missing: true}}
	show := atWidths(t, map[string]any{"/v1/wireguard": []netif.TunnelStatus{{Name: "wg0", Up: true, Peers: []netif.PeerStatus{{PublicKey: "A"}}}, {Name: "wg1", Up: true, Sources: missing}, {Name: "wg2", Sources: missing}}})
	for _, columns := range []int{0, 80} {
		got := strings.Join(strings.Fields(show(columns, "show wireguard")), " ")
		for _, want := range []string{"Interface Peer State ", "wg0 A up never ", "wg1 - no source address ", "wg2 - disabled "} {
			if !strings.Contains(got, want) {
				t.Errorf("no %q in %s", want, got)
			}
		}
	}
}

// TestLiveHeading names the sessions that may be below the end of a small terminal.
func TestLiveHeading(t *testing.T) {
	show := atWidths(t, map[string]any{"/v1/bgp/sessions": harshSessions("")})
	for columns, want := range map[int]string{
		0:  "3 of 5 established\nNot established: 192.0.2.10, 192.0.2.11, 198.51.100.0/24\n\n",
		50: "\nNot established: 192.0.2.10, 192.0.2.11, 1 more\n\n", 36: "\nNot established: 192.0.2.10, 2 more\n\n", 20: "\nNot established: 3\n\n",
	} {
		if got := show(columns, "monitor bgp"); !strings.Contains(got, strings.Replace(want, "3 of 5", "2 of 5", 1)) {
			t.Errorf("%d columns: no %q in:\n%s", columns, want, got)
		}
	}
	if got := atWidths(t, map[string]any{"/v1/bgp/sessions": harshSessions("")[:1]})(80, "monitor bgp"); strings.Contains(got, "Not established") {
		t.Errorf("got:\n%s", got)
	}
}

// TestLiveWidths: a time that gets longer does not move the columns behind it.
func TestLiveWidths(t *testing.T) {
	at := func(d time.Duration) [2]int {
		show := atWidths(t, map[string]any{"/v1/bgp/sessions": []*bird.Session{{Neighbor: "192.0.2.1", State: established, Since: before(d)}},
			"/v1/interfaces": []api.Interface{{Link: netif.Link{Name: "eth0", Up: true, LastChange: time.Now().Add(-d)}}}})
		return [2]int{strings.Index(show(0, "monitor bgp"), "IPv4"), strings.Index(show(0, "monitor interfaces"), "Input")}
	}
	if a, b := at(2*time.Hour), at(365*24*time.Hour+23*time.Hour); a != b || a[0] < 0 || a[1] < 0 {
		t.Errorf("columns at %v and %v", a, b)
	}
}

// TestUpdateRates: withdrawn routes are work as well.
func TestUpdateRates(t *testing.T) {
	var b strings.Builder
	s, m := &Shell{Out: &b, plain: true}, newMeter()
	start := time.Now().Add(-100 * time.Second)
	m.rate(" 192.0.2.1 in", 0, start)
	m.rate(" 192.0.2.1 out", 0, start)
	s.bgpRates(m, []*bird.Session{{Neighbor: "192.0.2.1", State: established, Families: []*bird.Family{
		{Name: "inet", UpdatesReceived: 20000, WithdrawsReceived: 10000, UpdatesSent: 2000, WithdrawsSent: 1000}, {Name: "inet6", UpdatesReceived: 6000, WithdrawsReceived: 4000, UpdatesSent: 600, WithdrawsSent: 400}}}})
	f := strings.Fields(strings.Split(b.String(), "\n")[1])
	in, _ := strconv.Atoi(f[6])
	out, _ := strconv.Atoi(f[7])
	if in <= 360 || in > 400 || out <= 36 || out > 40 { // less on a slow machine
		t.Errorf("%d in, %d out:\n%s", in, out, b.String())
	}
}

// TestImportance: nothing stays while something more important goes.
func TestImportance(t *testing.T) {
	fields := []field{{name: "Name"}, {name: "Packets", right: true, rank: 3}, {name: "Bytes", right: true, rank: 5}}
	rows := [][]string{{"abcdefghij", "123456789012", "1 B"}}
	for limit, want := range map[int][]int{31: {10, 12, 5}, 30: {10, 12, 0}, 24: {10, 12, 0}, 23: {10, 0, 0}} {
		if got := fit(fields, rows, limit); !slices.Equal(got, want) {
			t.Errorf("%d columns: %v, want %v", limit, got, want)
		}
	}
}

// TestCacheStates: a connection that is down says what it does.
func TestCacheStates(t *testing.T) {
	c := func(name, state string, x *bird.Cache) bird.Connection {
		return bird.Connection{Kind: bird.RPKI, Name: name, Up: state == "up Established", State: state, RPKI: x}
	}
	data := map[string]any{"/v1/system/memory": memguard.Status{}, "/v1/routes/connections": []bird.Connection{c("a", "up Established", &bird.Cache{}), c("b", "start Connecting", &bird.Cache{}),
		c("c", "up Cache-Error-No-Data-Available", &bird.Cache{Session: "7", IPv4: 1234}), c("d", "down Down", nil), c("e", "down", nil)}}
	got := strings.Join(strings.Fields(atWidths(t, data)(0, "show rpki")), " ")
	if want := "a up - 0 0 - b down, connecting - - - - c down, cache error no data available - 1,234 0 - d down - - - - e down - - - -"; !strings.HasSuffix(got, want) {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// TestLineBreaks: a text with lines does not break the line of a list.
func TestLineBreaks(t *testing.T) {
	show := atWidths(t, map[string]any{"/v1/config/history": []api.Commit{{ID: 1, User: "jo", Comment: "one\ntwo\tthree"}}})
	for _, columns := range []int{0, 120} {
		if got := show(columns, "show system commit"); !strings.HasSuffix(got, "  -     jo    one two three\n") || strings.Count(got, "\n") != 2 {
			t.Errorf("got: %q", got)
		}
	}
}

func TestRenewalFailed(t *testing.T) {
	show := atWidths(t, map[string]any{"/v1/system/certificates": []certs.Status{{Name: "web", Valid: true, Error: longText, NotAfter: time.Now()}, {Name: "www", Valid: true, NotAfter: time.Now()}}})
	if got := show(0, "show system certificates"); !strings.Contains(got, "web          valid, renewal failed  ") || !strings.Contains(got, "www          valid                  ") {
		t.Errorf("got:\n%s", got)
	}
}

// TestGreeting counts the problems if they are too many for it.
func TestGreeting(t *testing.T) {
	d := dashboard{}
	for range 6 {
		d.sessions = append(d.sessions, &bird.Session{Neighbor: "192.0.2.1", State: "Active", Since: before(time.Hour)})
	}
	if got := d.brief(&Shell{plain: true}); !strings.Contains(got, "  ! 6 problems\n") || strings.Count(got, "! ") != 5 {
		t.Errorf("got:\n%s", got)
	}
	d.sessions = d.sessions[:4]
	if got := d.brief(&Shell{plain: true}); strings.Contains(got, "problems") || strings.Count(got, "! ") != 4 {
		t.Errorf("got:\n%s", got)
	}
}

// TestDetails has what lists leave out.
func TestDetails(t *testing.T) {
	show := atWidths(t, map[string]any{"/v1/bgp/sessions": harshSessions(""), "/v1/interfaces": harshInterfaces()})
	for line, want := range map[string][]string{
		"show bgp neighbor 192.0.2.10":        {"Last error:", longText},
		"show bgp neighbor " + longAddress:    {"Description:", longText, "1,234,567"},
		"show bgp neighbor 192.0.2.10 detail": {time.Now().UTC().Format("2006-"), " UTC"},
		"show interfaces eth10.4094":          {"Description:", longText, "Instance:", "CUSTOMER-AB", "1,234,567,890"},
	} {
		got := show(0, line)
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: no %q in:\n%s", line, w, got)
			}
		}
		if j := show(0, line+" | display json"); strings.Contains(j, ",234,") {
			t.Errorf("%s: JSON has numbers for people:\n%s", line, j)
		}
	}
}

// TestGroupsAndSpeed: an instance has a column if it is not the default one, and a card that
// cannot send and receive at once is told from others.
func TestGroupsAndSpeed(t *testing.T) {
	address := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	groups := []vrrp.Status{{Interface: "eth0", Group: 1, Family: "inet", State: vrrp.Active, Since: time.Now(), Addresses: address}, {Interface: "eth1", Group: 20, Instance: "red", Family: "inet", State: vrrp.Down, Since: time.Now(), Addresses: address}}
	half := netif.Link{Name: "eth0", Up: true, Hardware: &netif.Hardware{LinkMode: netif.LinkMode{Speed: 100, Duplex: "half"}}}
	show := atWidths(t, map[string]any{"/v1/vrrp": groups, "/v1/interfaces": []api.Interface{{Link: half}}})
	for line, want := range map[string][]string{"show vrrp": {"Interface  Group  Instance  State ", "eth0           1  default   active ", "eth1          20  red       down "}, "show interfaces": {"  100m half "}} {
		for _, w := range want {
			if got := show(0, line); !strings.Contains(got, w) {
				t.Errorf("%s: no %q in:\n%s", line, w, got)
			}
		}
	}
}

// TestColumnsOfCharacters: some characters take two columns, and others none.
func TestColumnsOfCharacters(t *testing.T) {
	for text, want := range map[string]int{"Zürich": 6, "Zu\u0308rich": 6, "東京": 4, "서울": 4, "\x1b[31m東\x1b[0m": 2, "🚀": 2} {
		if got := width(text); got != want {
			t.Errorf("%s: %d, want %d", text, got, want)
		}
	}
	for columns, want := range map[int]string{5: "u\u0308東京", 4: "u\u0308東", 3: "u\u0308東", 2: "u\u0308", 1: "u\u0308", 0: ""} {
		if got := clip("u\u0308東京", columns); got != want {
			t.Errorf("%d: %q, want %q", columns, got, want)
		}
	}
	if got := window("東京x", 1, 3); got != " 京" {
		t.Errorf("from the middle of one: %q", got)
	}
	l := []*bird.Session{{Neighbor: "192.0.2.1", State: "Active", Description: strings.Repeat("東京", 30)}, {Neighbor: "192.0.2.2", State: "Active"}}
	for line := range strings.Lines(atWidths(t, map[string]any{"/v1/bgp/sessions": l})(80, "show bgp")) {
		if width(strings.TrimRight(line, "\n")) > 80 {
			t.Errorf("too long: %s", line)
		}
	}
}
