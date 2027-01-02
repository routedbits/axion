package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/dns"
	"github.com/routedbits/axion/internal/lldp"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/vrrp"
)

// answers replaces what some requests return.
func answers(t *testing.T, columns int, data map[string]any) func(line string) string {
	t.Helper()
	cl, _ := socketFor(t, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if x, ok := data[r.URL.Path]; ok {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(x)
				return
			}
			h.ServeHTTP(w, r)
		})
	})
	c := newConsole()
	c.columns, c.lines = columns, 24
	var out strings.Builder
	s := &Shell{Client: cl, Out: &out, User: "root", Host: "r1", screen: &screen{Terminal: c}, plain: true, once: true}
	if columns == 0 {
		s.screen = nil
	}
	return func(line string) string {
		t.Helper()
		out.Reset()
		if err := s.Run(context.Background(), line); err != nil {
			t.Errorf("%s: %v", line, err)
		}
		return out.String()
	}
}

// TestIdentityIsComplete: what tells one line from another is not cut, on a console with
// 80 columns as well as without a limit.
func TestIdentityIsComplete(t *testing.T) {
	const zone, port, user = "d.c.b.a.8.7.6.5.4.3.2.1.8.b.d.0.1.0.0.2.ip6.arpa", "hundred-gigabit-ethernet-1/0/24.4094", "automation-of-the-network-operations"
	addr := netip.MustParseAddr
	now := time.Now()
	version := dns.Version{Time: now.Add(-50 * time.Hour), User: user, SHA256: strings.Repeat("89abcdef", 8), Size: 1240}
	session := func(instance string) *bird.Session {
		return &bird.Session{Instance: instance, Neighbor: longAddress, PeerAS: 4200000001, State: "Active", LastError: "refused"}
	}
	data := map[string]any{
		"/v1/dns":                               dns.Status{Servers: []dns.ServerStatus{{Name: "ns1", State: dns.Answering, Since: now, Zones: []dns.ZoneStatus{{Name: zone, Loaded: true, Signed: true, SignaturesUntil: now, Contents: &version}}}}},
		"/v1/dns/zones/ns1/example.net/history": []dns.Version{version},
		"/v1/routes/connections":                []bird.Connection{{Kind: bird.RPKI, Name: "cache", State: "up Established", Up: true, Since: now.Format(time.RFC3339), RPKI: &bird.Cache{Address: longAddress, IPv4: 543210, IPv6: 123456}}},
		"/v1/lldp/neighbors":                    []lldp.Neighbor{{Interface: "eth10", Port: port, System: "switch1.building7.fra.example.net", PortDescription: longText, Expires: now.Add(90 * time.Minute)}},
		"/v1/vrrp":                              []vrrp.Status{{Interface: "eth1", Group: 10, Family: "inet", Addresses: []netip.Addr{addr("192.0.2.1"), addr("192.0.2.2")}, State: vrrp.Active, Since: now, Router: "192.0.2.3"}},
		"/v1/bgp/sessions":                      []*bird.Session{session(""), session("CUSTOMER-AB")},
		"/v1/maintenance":                       []maintenance.Status{{Work: maintenance.Work{Since: now}, Sessions: []maintenance.Session{{Target: maintenance.Target{Instance: "CUSTOMER-AB", Neighbor: longAddress}, State: established, Active: 1234567, Advertised: 1234567, Interface: "eth10.4094"}}}},
	}
	for _, columns := range []int{80, 0} {
		run := answers(t, columns, data)
		for line, want := range map[string][]string{
			"show dns":                         {"  " + zone, "loaded"},
			"show dns history ns1 example.net": {user},
			"show rpki":                        {"cache up", longAddress},
			"show lldp neighbors":              {port},
			"show vrrp":                        {"192.0.2.1", "192.0.2.2"},
			"monitor bgp":                      {"Instance", "CUSTOMER-AB", "default"},
			"monitor":                          {"CUSTOMER-AB  4200000001", "BGP " + longAddress + " in CUSTOMER-AB (AS"},
			"show bgp":                         {longAddress + " CUSTOMER-AB", longAddress + " default"},
			"show maintenance":                 {"CUSTOMER-AB", established},
		} {
			got := run(line)
			for _, w := range want {
				if !strings.Contains(strings.Join(strings.Fields(got), " "), strings.Join(strings.Fields(w), " ")) {
					t.Errorf("%s at %d columns: no %q in:\n%s", line, columns, w, got)
				}
			}
			for l := range strings.Lines(got) {
				if columns > 0 && width(strings.TrimRight(l, "\n")) > columns {
					t.Errorf("%s: %d columns: %s", line, width(l), l)
				}
			}
		}
	}
	// A program finds all addresses of a group on its line.
	if got := answers(t, 0, data)("show vrrp | match active"); !strings.Contains(got, "192.0.2.1, 192.0.2.2") {
		t.Errorf("got:\n%s", got)
	}
}

// TestVRRPLines: each group is one line that is complete in itself, even if it is longer than
// the terminal.
func TestVRRPLines(t *testing.T) {
	addr := netip.MustParseAddr
	second := "2001:db8:ffff:eeee:dddd:cccc:bbbb:aaaa"
	run := answers(t, 80, map[string]any{"/v1/vrrp": []vrrp.Status{
		{Interface: "eth10.4094", Group: 255, Family: "inet6", State: vrrp.Standby, Since: time.Now(), Router: "fe80::5054:ff:fe12:3456",
			Addresses: []netip.Addr{addr("fe80::1"), addr(longAddress), addr(second)}},
		{Interface: "eth1", Group: 10, Family: "inet6", State: vrrp.Active, Since: time.Now(), Addresses: []netip.Addr{addr("fe80::1")}},
	}})
	lines := strings.Split(strings.TrimSpace(run("show vrrp")), "\n")
	if len(lines) != 3 || !strings.HasSuffix(lines[0], "Addresses") || !strings.HasPrefix(lines[2], "eth10.4094") || !strings.HasSuffix(lines[2], "  "+longAddress+", "+second) ||
		strings.Contains(lines[2], "fe80::1,") || !strings.HasSuffix(lines[1], "  fe80::1") {
		t.Errorf("got:\n%s", strings.Join(lines, "\n"))
	}
}

// TestPortRoom: the name of a port has all the room that is there, and strangers cannot take more.
func TestPortRoom(t *testing.T) {
	show := func(port, system string) string {
		return answers(t, 80, map[string]any{"/v1/lldp/neighbors": []lldp.Neighbor{{Interface: "eth0", Port: port, System: system, Expires: time.Now().Add(90 * time.Minute)}}})("show lldp neighbors")
	}
	if port := strings.Repeat("p", 50); !strings.Contains(show(port, "r2"), port) {
		t.Errorf("cut although it fits:\n%s", show(port, "r2"))
	}
	got := show(strings.Repeat("p", 250), "switch1.building7.fra.example.net")
	if !strings.Contains(got, "ppp…") {
		t.Errorf("got:\n%s", got)
	}
	for l := range strings.Lines(got) {
		if width(strings.TrimRight(l, "\n")) > 80 {
			t.Errorf("too long: %s", l)
		}
	}
}
