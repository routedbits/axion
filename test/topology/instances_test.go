//go:build topology

package topology

import (
	"fmt"
	"testing"
)

// TestInstances: two customers with the same addresses and AS numbers have a
// router in common and never meet.
//
//	a1 ---\     /--- a2
//	       middle
//	b1 ---/     \--- b2
func TestInstances(t *testing.T) {
	instance := func(name, first, second string) string {
		return fmt.Sprintf(`interfaces {
  %[2]s { family inet { address 10.91.12.1/24; } family inet6 { address 2001:db8:12::1/64; } }
  %[3]s { family inet { address 10.91.13.1/24; } family inet6 { address 2001:db8:13::1/64; } }
}
routing-instances { %[1]s { interface [ %[2]s %[3]s ]; %[4]s %[5]s } }
`, name, first, second, external(2, 12, "bfd;"), external(3, 13, "bfd;"))
	}
	const only = "routing-options { static { 10.92.9.0/24 { discard; } 2001:db8:9209::/48 { discard; } } }\n"
	n := start(t, map[string]string{
		"middle": base(1) + instance("MGMT", "eth1", "eth2") + instance("blue", "eth3", "eth4"),
		"a1":     base(2, 12) + external(1, 12, "bfd;"), "a2": base(3, 13) + external(1, 13, "bfd;"),
		"b1": base(2, 12) + external(1, 12, "bfd;"), "b2": base(3, 13) + external(1, 13, "bfd;") + only,
	}, link{"middle:eth1", "a1:eth1"}, link{"middle:eth2", "a2:eth1"}, link{"middle:eth3", "b1:eth1"}, link{"middle:eth4", "b2:eth1"})
	for _, r := range []string{"a1", "a2", "b1", "b2"} {
		n.established(r, 2)
	}
	n.reachesNetwork("a1", 2, 3)
	n.reachesNetwork("b1", 2, 3)
	n.networkVia("b1", 9, 12, 1)
	n.lacks("a1", 9) // a network of the other customer
	n.lacks("a1", 1) // the default instance

	n.silence("a2")
	n.lacks("a1", 3)
	n.networkVia("b1", 3, 12, 1)
	n.reachesNetwork("b1", 2, 3)
}
