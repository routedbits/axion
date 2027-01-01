//go:build topology

package topology

import (
	"fmt"
	"testing"
)

// TestCarriers: GRE and IPIP tunnels through two uplinks with the same
// addresses, in two instances, with BGP over them. NAT on an uplink leaves the
// tunnels alone.
//
//	    /-- red ---- b   gre1 over IPv4, from a loopback address
//	a --
//	    \\-- green -- c   ipip1 over IPv6
func TestCarriers(t *testing.T) {
	uplink := func(name string, own int) string {
		return fmt.Sprintf("interfaces { %s { family inet { address 10.91.12.%[2]d/24; } family inet6 { address 2001:db8:12::%[2]d/64; } } }\n", name, own)
	}
	tunnel := func(name string, own, network int, settings string) string {
		return fmt.Sprintf("interfaces { %s { family inet { address 10.91.%[2]d.%[3]d/24; } family inet6 { address 2001:db8:%[2]d::%[3]d/64; } tunnel { %[4]s } } }\n", name, network, own, settings)
	}
	n := start(t, map[string]string{
		"a": base(1) + uplink("eth1", 1) + uplink("eth2", 1) + `interfaces { dum1 { family inet { address 10.99.1.1/32; } } }
nat { source { rule m { from { out-interface eth1; source-address 0.0.0.0/0; } then { address 10.91.12.77; } } } }
routing-instances { red { interface [ eth1 dum1 ]; } green { interface eth2; } }
` + tunnel("gre1", 1, 50, "remote-address 10.91.12.2; local-interface dum1; routing-instance red; key 7;") + external(2, 50, "") +
			tunnel("gre2", 1, 55, "remote-address 10.91.12.2; routing-instance red;") +
			tunnel("ipip1", 1, 60, "remote-address 2001:db8:12::2; local-interface eth2; routing-instance green;") + external(3, 60, ""),
		"b": base(2) + uplink("eth1", 2) + "routing-options { static { 10.99.0.0/16 { next-hop 10.91.12.1; } } }\n" +
			tunnel("gre1", 2, 50, "remote-address 10.99.1.1; local-address 10.91.12.2; key 7;") + external(1, 50, "") +
			tunnel("gre2", 2, 55, "remote-address 10.91.12.1;"),
		"c": base(3) + uplink("eth1", 2) + tunnel("ipip1", 3, 60, "remote-address 2001:db8:12::1; local-interface eth1;") + external(1, 60, ""),
	}, link{"a:eth1", "b:eth1"}, link{"a:eth2", "c:eth1"})
	n.established("a", 4)
	n.networkVia("a", 2, 50, 2)
	n.reachesNetwork("a", 1, 2)
	n.reachesNetwork("a", 1, 3)
	n.reachesNetwork("b", 2, 3) // from one tunnel into the other
	n.shows("a", "show interfaces gre1", "gre, MTU 1472", "10.99.1.1 to 10.91.12.2", "routing instance red")
	n.shows("a", "ping 10.91.50.2 size 1444 count 1", "1 received")
	n.shows("a", "ping 10.91.55.2 count 2", "2 received") // without a source address

	n.configure("b", "set interfaces gre1 tunnel key 8")
	n.shows("a", "ping 10.91.50.2 count 2", "0 received")
	n.configure("a", "set interfaces gre1 tunnel key 8")
	n.established("a", 4)
	n.reachesNetwork("a", 1, 2)
}
