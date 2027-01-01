//go:build e2e

package e2e

import (
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/cpu"
	"github.com/routedbits/axion/internal/dns"
	"github.com/routedbits/axion/internal/features/firewall"
	"github.com/routedbits/axion/internal/testutil"
)

const dnsServers = `
interfaces {
  eth1 { family inet { address 10.0.3.15/24; } }
  eth2 { family inet { address 10.0.4.1/24; } family inet6 { address 2001:db8:4::1/64; } }
  eth3 { family inet { address 10.0.5.1/24; } family inet6 { address 2001:db8:5::1/64; } }
  dum1 { family inet { address 10.0.9.1/32; } family inet6 { address 2001:db8:9::1/128; } }
  dum2 { family inet { address 10.0.9.2/32; } family inet6 { address 2001:db8:9::2/128; } }
}
routing-instances { RED { interface [ eth1 eth3 dum2 ]; routing-options { static {
  192.0.2.54/32 { next-hop 10.0.5.2; }
  2001:db8::54/128 { next-hop 2001:db8:5::2; }
} } } }
firewall { input IN; forward F;
  filter IN { term questions { from { protocol udp; destination-port 53; } then accept; } term other { then accept; } }
  filter F { term questions { from { state new; protocol udp; destination-port 53; } then accept; } term other { then accept; } }
}
dns {
  server main { address [ 10.0.2.15 10.0.9.1 2001:db8:9::1 ]; service-address [ 192.0.2.53 192.0.2.54 2001:db8::53 2001:db8::54 ]; zone main.example { dnssec { key k { private-key GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ=; } } } }
  server red { routing-instance RED; address [ 10.0.3.15 10.0.9.2 2001:db8:9::2 ]; service-address [ 192.0.2.53 2001:db8::53 ]; memory-limit 40; zone red.example; }
}
`

// lookUp asks a server behind a local port for the address of ns in a zone.
func lookUp(port, zone string) string {
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("ns." + zone + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, err := q.Pack()
	if err != nil {
		return err.Error()
	}
	c, err := net.Dial("udp", "127.0.0.1:"+port)
	if err != nil {
		return err.Error()
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = c.Write(b)
	a := make([]byte, 4096)
	n, err := c.Read(a)
	if err != nil {
		return "no answer"
	}
	var m dnsmessage.Message
	if err := m.Unpack(a[:n]); err != nil {
		return err.Error()
	}
	for _, r := range m.Answers {
		if x, ok := r.Body.(*dnsmessage.AResource); ok {
			return net.IP(x.A[:]).String()
		}
	}
	return m.RCode.String()
}

// Cables to eth2 and eth3: each packet of this port is one of Ethernet.
var cables = map[string]string{"02": "18481", "03": "18482"}

func cable(mac string) []string {
	return []string{"-netdev", "socket,id=c" + mac + ",udp=127.0.0.1:18480,localaddr=127.0.0.1:" + cables[mac], "-device", "virtio-net-pci,netdev=c" + mac + ",mac=52:54:00:00:53:" + mac}
}

// checkTracking sends questions, each from another port, and looks how many connections the
// kernel makes of them: none if they are for a server of this router, in the default
// instance and in RED, whatever interface has its address.
func checkTracking(t *testing.T, c *client.Client) {
	t.Helper()
	const questions = 200
	connections := func() int64 {
		i, err := client.Get[api.Info](ctx, c, "/v1/system", nil)
		check(t, err)
		return i.Connections
	}
	// arrived counts those that the filter for packets to this router, or through it, saw.
	arrived := func(filter string) uint64 {
		l, err := client.Get[[]firewall.Filter](ctx, c, "/v1/firewall/filters", nil)
		check(t, err)
		for _, f := range l {
			if f.Name == filter {
				return f.Terms[0].Packets
			}
		}
		t.Fatalf("no filter %s: %+v", filter, l)
		return 0
	}
	var last int64
	for i, tt := range []struct {
		what, mac, from, to string
		tracked             bool
	}{
		{"default, address", "02", "10.0.4.2", "10.0.9.1", false},
		{"default, address", "02", "2001:db8:4::2", "2001:db8:9::1", false},
		{"default, service address", "02", "10.0.4.2", "192.0.2.53", false},
		{"default, service address", "02", "2001:db8:4::2", "2001:db8::53", false},
		{"RED, address", "03", "10.0.5.2", "10.0.9.2", false},
		{"RED, address", "03", "2001:db8:5::2", "2001:db8:9::2", false},
		{"RED, service address", "03", "10.0.5.2", "192.0.2.53", false},
		{"RED, service address", "03", "2001:db8:5::2", "2001:db8::53", false},
		// Only the default instance has these, and RED knows another router for them.
		{"RED, forwarded", "03", "10.0.5.2", "192.0.2.54", true},
		{"RED, forwarded", "03", "2001:db8:5::2", "2001:db8::54", true},
	} {
		// Those before must not go away while this counts. The kernel takes its time.
		for end := time.Now().Add(patience); last > questions/10 && connections() > questions/4 && time.Now().Before(end); {
			time.Sleep(time.Second)
		}
		mac, err := net.ParseMAC("52:54:00:00:53:" + tt.mac)
		check(t, err)
		s, err := net.Dial("udp", "127.0.0.1:"+cables[tt.mac])
		check(t, err)
		filter := map[bool]string{false: "IN", true: "F"}[tt.tracked]
		seen, before := arrived(filter), connections()
		for n := range questions {
			_, _ = s.Write(testutil.Frame(mac, netip.AddrPortFrom(netip.MustParseAddr(tt.from), uint16(20000+questions*i+n)), netip.AddrPortFrom(netip.MustParseAddr(tt.to), 53), make([]byte, 12)))
			time.Sleep(5 * time.Millisecond)
		}
		_ = s.Close()
		time.Sleep(500 * time.Millisecond)
		more, came := connections()-before, arrived(filter)-seen
		t.Logf("%s, %s: %d questions, %d arrived in %s, %d more connections", tt.what, tt.to, questions, came, filter, more)
		// Other connections come and go meanwhile, and a slow machine may lose packets.
		if came < questions/2 || tt.tracked != (more > int64(came)*3/4) || !tt.tracked && more > questions/10 {
			t.Errorf("%s, %s: tracked should be %v", tt.what, tt.to, tt.tracked)
			routes, err := client.Get[json.RawMessage](ctx, c, "/v1/routes", url.Values{"instance": {"RED"}})
			t.Logf("routes of RED: %s, %v", routes, err)
			neighbors, err := client.Get[json.RawMessage](ctx, c, "/v1/neighbors", nil)
			t.Logf("neighbors: %s, %v", neighbors, err)
		}
		last = more
	}
}

// TestDNS has two servers, one of them in a routing instance, and the real limits.
func TestDNS(t *testing.T) {
	const port, mainPort, redPort = "18476", "18477", "18478"
	forwarded := nic(port)
	forwarded[1] += ",hostfwd=udp:127.0.0.1:" + mainPort + "-10.0.2.15:53"
	// With 128 MB, the machine would mostly wait for memory.
	machine := args([]string{"-m", "256"}, drive(installed(t)), forwarded, []string{"-nic", "user,model=virtio-net-pci,net=10.0.3.0/24,hostfwd=udp:127.0.0.1:" + redPort + "-10.0.3.15:53"}, cable("02"), cable("03"))
	v := boot(t, machine...)
	v.configure(management("dns1") + dnsServers)
	c := remote(t, port)
	status := func() map[string]dns.ServerStatus {
		s, err := client.Get[dns.Status](ctx, c, "/v1/dns", nil)
		check(t, err)
		out := map[string]dns.ServerStatus{}
		for _, x := range s.Servers {
			out[x.Name] = x
		}
		return out
	}
	both := func(what string) {
		t.Helper()
		for end := time.Now().Add(patience); ; time.Sleep(500 * time.Millisecond) {
			s := status()
			if s["main"].Announced && s["red"].Announced && lookUp(mainPort, "main.example") == "192.0.2.1" && lookUp(redPort, "red.example") == "192.0.2.2" {
				break
			}
			if time.Now().After(end) {
				t.Fatalf("%s: %+v, %s and %s", what, s, lookUp(mainPort, "main.example"), lookUp(redPort, "red.example"))
			}
		}
		// Neither knows the zones of the other.
		for port, zone := range map[string]string{mainPort: "red.example", redPort: "main.example"} {
			if got := lookUp(port, zone); got != "RCodeRefused" {
				t.Errorf("%s: %s behind port %s: %s", what, zone, port, got)
			}
		}
	}
	put := func(server, text string) error {
		return c.Do(ctx, http.MethodPut, "/v1/dns/zones/"+server+"/"+server+".example", nil, strings.NewReader("$TTL 300\n@ SOA ns hostmaster 1 3600 600 86400 300\n@ NS ns\n"+text), nil)
	}
	check(t, put("main", "ns A 192.0.2.1\n"))
	check(t, put("red", "ns A 192.0.2.2\n"))
	both("first")
	checkTracking(t, c)
	var refused *client.Error
	if err := put("main", "ns A 192.0.2\n"); !errors.As(err, &refused) || refused.Status != http.StatusUnprocessableEntity || refused.Message != "line 4: invalid IPv4 address" {
		t.Errorf("%v", err)
	}
	var edited api.ZoneChange
	check(t, c.Do(ctx, http.MethodPost, "/v1/dns/zones/main/main.example/records", nil, api.RecordsRequest{Change: dns.AddRecords, Records: dns.Records{Name: "www", Type: "A"}, Values: dns.Values{Values: []string{"192.0.2.3"}}}, &edited))

	knots := func() map[int]cpu.Process {
		l, err := client.Get[[]cpu.Process](ctx, c, "/v1/system/processes", nil)
		check(t, err)
		out := map[int]cpu.Process{}
		for _, p := range l {
			if p.Name == "knotd" {
				out[p.PID] = p
			}
		}
		return out
	}
	before := knots()
	users := map[string]bool{}
	for _, p := range before {
		t.Logf("knotd runs as %s with %d KB", p.User, p.Memory>>10)
		users[p.User] = strings.HasPrefix(p.User, "knot")
	}
	if len(users) != 2 || slices.Contains(slices.Collect(maps.Values(users)), false) {
		t.Errorf("users %v", users)
	}
	// The servers do not notice when the daemon starts again.
	_ = c.Do(ctx, http.MethodPost, "/v1/services/axion/restart", nil, nil, nil)
	time.Sleep(3 * time.Second)
	c = remote(t, port)
	both("after a restart of the daemon")
	after := knots()
	for pid := range before {
		if _, ok := after[pid]; !ok || len(after) != 2 {
			t.Errorf("processes %+v became %+v", before, after)
		}
	}
	// Contents are still there after a restart.
	reboot(t, v, c)
	boot(t, machine...)
	c = remote(t, port)
	both("after a restart of the router")
	if v := status()["main"].Zones[0].Contents; v == nil || v.SHA256 != edited.SHA256 || !slices.Equal(v.Edited, []string{"www.main.example. A"}) {
		t.Errorf("%+v instead of %+v", v, edited)
	}
}
