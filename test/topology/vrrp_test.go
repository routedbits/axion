//go:build topology

package topology

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

// TestSharedGateway: two routers share the gateway of a host. Whatever fails, it reaches
// the network behind c.
//
//	  c
//	 / \
//	a   b
//	 \ /
//	  h
func TestSharedGateway(t *testing.T) {
	gateway := func(own, priority int) string {
		return fmt.Sprintf(`policy-options { policy-statement ALL { term connected { from protocol direct; then accept; } } }
protocols { vrrp { interface eth2 { group 7 { virtual-address [ 10.91.50.100 fe80::100 2001:db8:50::100 ]; priority %d; track { interface eth1; route 10.92.3.0/24; } } } } }
`, priority) + external(3, own*10+3, "bfd;")
	}
	n := start(t, map[string]string{
		"a": base(1, 13, 50) + gateway(1, 200),
		"b": base(2, 23, 50) + gateway(2, 100),
		"c": base(3, 13, 23) + external(1, 13, "bfd;") + external(2, 23, "bfd;"),
		"h": host,
	}, link{"a:eth1", "c:eth1"}, link{"b:eth1", "c:eth2"}, link{"a:eth2", "b:eth2", "h:eth1"})
	n.established("c", 4)
	docker(t, "exec", prefix+"h", "sh", "-c", `ip addr flush dev eth1 scope global; ip addr add 10.91.50.9/24 dev eth1; ip addr add 2001:db8:50::9/64 dev eth1 nodad
ip route replace default via 10.91.50.100; ip -6 route replace default via fe80::100 dev eth1`)
	reaches := func(why, active, standby string) {
		t.Helper()
		n.until(why+": "+active+" has the addresses", func() (bool, string) {
			a, b := n.run(active, "show vrrp"), n.run(standby, "show vrrp")
			return strings.Count(a, " active ") == 2 && !strings.Contains(b, " active "), a + b
		})
		d := n.reaches("h", "10.91.50.9", "10.92.3.1") + n.reaches("h", "2001:db8:50::9", "2001:db8:9203::1")
		t.Logf("%s: after %v", why, d)
	}
	reaches("start", "a", "b")

	// Nothing of this moves the address, so no packet is lost.
	ping := exec.Command("docker", "exec", prefix+"h", "ping", "-i", "0.2", "-c", "50", "10.92.3.1")
	var out strings.Builder
	ping.Stdout = &out
	if err := ping.Start(); err != nil {
		t.Fatal(err)
	}
	n.configure("a", "set interfaces eth2 description hosts")
	n.configure("a", "set protocols vrrp interface eth2 group 7 preempt-delay 2")
	if err := ping.Wait(); err != nil || !strings.Contains(out.String(), " 0% packet loss") {
		t.Errorf("a commit disturbs hosts: %v\n%s", err, out.String())
	}

	docker(t, "exec", prefix+"a", "ip", "link", "set", "eth1", "down")
	reaches("a has no uplink", "b", "a")
	n.shows("a", "show vrrp detail", "1 instead of 200", "interface eth1, route 10.92.3.0/24")
	docker(t, "exec", prefix+"a", "ip", "link", "set", "eth1", "up")
	reaches("the uplink is back", "a", "b")

	docker(t, "pause", prefix+"a")
	n.shows("b", "show vrrp", " active ")
	n.until("h uses b", func() (bool, string) {
		out := docker(t, "exec", prefix+"h", "ip", "neigh") + docker(t, "exec", prefix+"b", "ip", "-br", "link", "show", "eth2")
		f := strings.Fields(out[strings.LastIndex(out, "eth2"):])
		return strings.Count(out, f[2]) >= 3, out
	})
	docker(t, "unpause", prefix+"a")
	reaches("a works again", "a", "b")
}
