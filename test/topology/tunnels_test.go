//go:build topology

package topology

import (
	"fmt"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/netif"
)

// TestTunnelInstances: the packets that carry tunnels have a routing instance
// and a source address of their own. The router a has two uplinks with the same
// addresses, in two instances, and a tunnel through each of them.
//
//	    /-- red ---- b   wg0, which is in the instance "inside"
//	a --
//	    \-- green -- c   wg1
func TestTunnelInstances(t *testing.T) {
	var private, public [3]string
	for i := range private {
		var err error
		if private[i], public[i], err = netif.GenerateKey(); err != nil {
			t.Fatal(err)
		}
	}
	tunnel := func(name string, own, peer, network int, settings, endpoint string) string {
		return fmt.Sprintf(`interfaces { %s {
  family inet { address 10.91.%[2]d.%[3]d/24; } family inet6 { address 2001:db8:%[2]d::%[3]d/64; }
  wireguard { private-key %[4]s; %[5]s peer other { public-key %[6]s; allowed-ips [ 0.0.0.0/0 ::/0 ]; %[7]s } } } }
`, name, network, own, private[own-1], settings, public[peer-1], endpoint)
	}
	uplink := func(name string, own int) string {
		return fmt.Sprintf("interfaces { %s { family inet { address 10.91.12.%[2]d/24; } family inet6 { address 2001:db8:12::%[2]d/64; } } }\n", name, own)
	}
	// The other ends wait, and learn the address of a from its packets.
	other := func(own, network int) string {
		return base(own) + uplink("eth1", 2) + tunnel("wg0", own, 1, network, "listen-port 51820;", "") +
			"routing-options { static { 10.99.0.0/16 { next-hop 10.91.12.1; } 2001:db8:9900::/40 { next-hop 2001:db8:12::1; } } }\n"
	}
	n := start(t, map[string]string{
		"a": base(1) + uplink("eth1", 1) + uplink("eth2", 1) + `interfaces {
  dum1 { family inet { address 10.99.1.1/32; } family inet6 { address 2001:db8:9901::1/128; } }
  dum2 { family inet { address 10.99.2.1/32; } family inet6 { address 2001:db8:9902::1/128; } } }
nat { source { rule m { from { out-interface eth1; source-address [ 0.0.0.0/0 ::/0 ]; } then { masquerade; } } } }
routing-instances { red { interface [ eth1 dum1 ]; } green { interface [ eth2 dum2 ]; } inside { interface wg0; } }
` + tunnel("wg0", 1, 2, 50, "listen-port 51820; routing-instance red; local-interface dum1;", "endpoint 10.91.12.2:51820;") +
			tunnel("wg1", 1, 3, 60, "listen-port 51821; routing-instance green;", `endpoint "[2001:db8:12::2]:51820";`),
		"b": other(2, 50), "c": other(3, 60),
	}, link{"a:eth1", "b:eth1"}, link{"a:eth2", "c:eth1"})
	inside := func() {
		t.Helper()
		n.shows("a", "ping 10.91.50.2 instance inside count 1", "1 received")
		n.shows("a", "ping 2001:db8:50::2 instance inside count 1", "1 received")
	}
	outside := func() {
		t.Helper()
		n.reaches("a", "10.91.60.1", "10.91.60.3")
		n.reaches("a", "2001:db8:60::1", "2001:db8:60::3")
	}
	inside()
	outside()
	n.shows("a", "show wireguard", " red ", " green ")
	n.shows("a", "show wireguard wg0", "Source:      10.99.1.1\n", "Source:      2001:db8:9901::1\n")
	n.shows("b", "show wireguard", "10.99.1.1:51820")
	n.shows("c", "show wireguard", "[2001:db8:12::1]:51821")

	// Changes while the tunnels are up.
	const wg1 = "interfaces wg1 wireguard "
	n.configure("a", "set "+wg1+"local-interface dum2")
	outside()
	n.shows("c", "show wireguard", "[2001:db8:9902::1]:51821")
	n.configure("a", "delete "+wg1+"peer other endpoint", "set "+wg1+"peer other endpoint 10.91.12.2:51820")
	outside()
	n.shows("c", "show wireguard", "10.99.2.1:51821")
	n.configure("a", "delete "+wg1+"local-interface")
	outside()
	n.shows("c", "show wireguard", "10.91.12.1:51821")
	inside()

	// Both tunnels change places: the peers are not behind these uplinks.
	n.configure("a", "set "+wg1+"routing-instance red", "set interfaces wg0 wireguard routing-instance green", "set interfaces wg0 wireguard local-interface dum2")
	n.until("c is out of reach", func() (bool, string) {
		out := n.run("a", "ping 10.91.60.3 count 1")
		return strings.Contains(out, "0 received"), out
	})
	n.configure("a", "set "+wg1+"routing-instance green", "set interfaces wg0 wireguard routing-instance red", "set interfaces wg0 wireguard local-interface dum1")
	inside()
	outside()

	// A tunnel in the default instance, as if nothing had ever been set.
	n.configure("a", "delete routing-instances green", "delete interfaces dum2", "delete "+wg1+"routing-instance")
	outside()
	n.shows("c", "show wireguard", "10.91.12.1:51821")
	inside()
}
