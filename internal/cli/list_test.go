package cli

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/bird"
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
		{Neighbor: "192.0.2.10", PeerAS: 64497, State: "OpenConfirm", Since: before(25 * time.Minute), LastError: longText},
		{Neighbor: "192.0.2.9", PeerAS: 64496, State: established, Since: before(3 * time.Second), Description: "Peer", Families: []*bird.Family{{Name: "inet"}}},
		{Neighbor: "192.0.2.11", PeerAS: 64498, State: "Down", Disabled: true, Since: before(51 * 24 * time.Hour), Families: full(0)},
	}
}

func harshInterfaces() []api.Interface {
	busy := netif.Link{Name: "eth10.4094", Instance: "CUSTOMER-AB", Up: true, Carrier: true, MTU: 9216, LastChange: time.Now().Add(-1000 * time.Hour),
		Rates: &netif.Rates{Seconds: 30, RxBits: 123.45e9, TxBits: 999.99e6}, Counters: netif.Counters{RxErrors: 1234567890, TxErrors: 1, TxDropped: 1234567890},
		Hardware: &netif.Hardware{LinkMode: netif.LinkMode{Speed: 100000, Duplex: "full"}}}
	return []api.Interface{{Link: netif.Link{Name: "eth0", Up: true, MTU: 1500, LastChange: time.Now().Add(-25 * time.Minute)}, Description: "Customer 4711"},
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
		{130, "show interfaces", "Interface Instance State Description For Errors Drops Speed MTU"},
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
		" 25m     -\n":                     show(120, "show bgp"),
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
