//go:build topology

package topology

import (
	"os"
	"os/exec"
	"regexp"
	"testing"
)

// example returns an example of the manual, counted from 0.
func example(t *testing.T, page string, n int) string {
	t.Helper()
	b, err := os.ReadFile("../../docs/" + page + ".md")
	if err != nil {
		t.Fatal(err)
	}
	all := regexp.MustCompile("(?s)```axion\n(.*?)```").FindAllStringSubmatch(string(b), -1)
	if n >= len(all) {
		t.Fatalf("%s has only %d examples", page, len(all))
	}
	return all[n][1]
}

// isolated fails if a packet from an address of a router is answered. What does work has to
// be tested before.
func (n network) isolated(router, from, to string) {
	n.t.Helper()
	if exec.Command("docker", "exec", prefix+router, "ping", "-c", "2", "-W", "1", "-I", from, to).Run() == nil {
		n.t.Errorf("%s reaches %s from %s", router, to, from)
	}
}

const services = `interfaces { eth1 { family inet { address 198.51.100.10/24; } family inet6 { address 2001:db8:5::10/64; } } }
routing-options { static { 0.0.0.0/0 { next-hop 198.51.100.1; } ::/0 { next-hop 2001:db8:5::1; } } }`

const customer = `routing-options { router-id 10.0.0.2; autonomous-system 64510; }
policy-options { policy-statement ALL { term all { then accept; } } }
`

// TestProviderEdgeExample: two customers with the same private network reach the shared
// services from their unique prefixes, and never each other.
func TestProviderEdgeExample(t *testing.T) {
	n := start(t, map[string]string{
		"pe": example(t, "examples", 1),
		"a": customer + `interfaces {
  eth1 { unit 100 { vlan-id 100; family inet { address 10.0.0.2/30; } family inet6 { address 2001:db8:a::2/64; } } }
  dum0 { family inet { address 203.0.113.1/26; address 10.1.5.1/24; } family inet6 { address 2001:db8:a100::1/48; } }
}
protocols { bgp { group pe { type external; peer-as 64496; import ALL; export ALL; neighbor 10.0.0.1; neighbor 2001:db8:a::1; } } }`,
		"b": `interfaces {
  eth1 { unit 200 { vlan-id 200; family inet { address 10.0.0.2/30; } family inet6 { address 2001:db8:b::2/64; } } }
  dum0 { family inet { address 203.0.113.65/26; address 10.1.5.1/24; } family inet6 { address 2001:db8:b100::1/48; } }
}
routing-options { static { 0.0.0.0/0 { next-hop 10.0.0.1; } ::/0 { next-hop 2001:db8:b::1; } } }`,
		"services": services,
	}, link{"pe:eth1", "a:eth1", "b:eth1"}, link{"pe:eth2", "services:eth1"}, link{"pe:eth0"})
	n.established("a", 2)
	for _, c := range []struct{ router, v4, v6 string }{{"a", "203.0.113.1", "2001:db8:a100::1"}, {"b", "203.0.113.65", "2001:db8:b100::1"}} {
		n.reaches(c.router, c.v4, "198.51.100.10")
		n.reaches(c.router, c.v6, "2001:db8:5::10")
		n.reaches("services", "198.51.100.10", c.v4)
		n.reaches("services", "2001:db8:5::10", c.v6)
		n.isolated(c.router, "10.1.5.1", "198.51.100.10") // the services have no route to it
	}
	n.isolated("b", "203.0.113.65", "203.0.113.1")
	n.isolated("b", "2001:db8:b100::1", "2001:db8:a100::1")
	n.isolated("a", "203.0.113.1", "203.0.113.65")
}

// TestCustomerExample: a customer reaches the services from the networks that are imported.
func TestCustomerExample(t *testing.T) {
	n := start(t, map[string]string{
		"pe": example(t, "vrf", 0),
		"a": customer + `interfaces {
  eth1 { family inet { address 10.1.0.2/24; } family inet6 { address 2001:db8:a::2/64; } }
  dum0 { family inet { address 10.2.0.1/16; } }
}
protocols { bgp { group pe { type external; peer-as 64496; import ALL; export ALL; neighbor 10.1.0.1; neighbor 2001:db8:a::1; } } }`,
		"services": services,
	}, link{"pe:eth1", "a:eth1"}, link{"pe:eth2", "services:eth1"})
	n.established("a", 2)
	n.reaches("a", "10.1.0.2", "198.51.100.10")
	n.reaches("a", "10.2.0.1", "198.51.100.10")
	n.reaches("services", "198.51.100.10", "10.2.0.1")
}
