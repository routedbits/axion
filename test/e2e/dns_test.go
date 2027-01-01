//go:build e2e

package e2e

import (
	"errors"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/cpu"
	"github.com/routedbits/axion/internal/dns"
)

const dnsServers = `
interfaces { eth1 { family inet { address 10.0.3.15/24; } } }
routing-instances { RED { interface eth1; } }
dns {
  server main { address 10.0.2.15; service-address [ 192.0.2.53 2001:db8::53 ]; zone main.example { dnssec { key k { private-key GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ=; } } } }
  server red { routing-instance RED; address 10.0.3.15; service-address 192.0.2.53; memory-limit 40; zone red.example; }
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

// TestDNS has two servers, one of them in a routing instance, and the real limits.
func TestDNS(t *testing.T) {
	const port, mainPort, redPort = "18476", "18477", "18478"
	forwarded := nic(port)
	forwarded[1] += ",hostfwd=udp:127.0.0.1:" + mainPort + "-10.0.2.15:53"
	machine := args(drive(installed(t)), forwarded, []string{"-nic", "user,model=virtio-net-pci,net=10.0.3.0/24,hostfwd=udp:127.0.0.1:" + redPort + "-10.0.3.15:53"})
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
	var refused *client.Error
	if err := put("main", "ns A 192.0.2\n"); !errors.As(err, &refused) || refused.Status != http.StatusUnprocessableEntity || refused.Message != "line 4: invalid IPv4 address" {
		t.Errorf("%v", err)
	}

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
}
