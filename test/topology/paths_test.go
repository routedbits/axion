//go:build topology

package topology

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// connected is a router without anything but addresses: router 2 has 10.91.12.2 and
// 2001:db8:12::2 on link 12.
func connected(own int, links ...int) string {
	s := fmt.Sprintf("system { host-name r%d; }\n", own)
	for i, l := range links {
		s += fmt.Sprintf("interfaces { eth%[1]d { family inet { address 10.91.%[2]d.%[3]d/24; } family inet6 { address 2001:db8:%[2]d::%[3]d/64; } } }\n", i+1, l, own)
	}
	return s
}

// via are static routes to the network of a link, through neighbors such as 12/2.
func via(link int, neighbors ...string) string {
	var v4, v6 []string
	for _, n := range neighbors {
		l, own, _ := strings.Cut(n, "/")
		v4, v6 = append(v4, "10.91."+l+"."+own), append(v6, "2001:db8:"+l+"::"+own)
	}
	return fmt.Sprintf("routing-options { static { 10.91.%[1]d.0/24 { next-hop [ %[2]s ]; } 2001:db8:%[1]d::/64 { next-hop [ %[3]s ]; } } }\n",
		link, strings.Join(v4, " "), strings.Join(v6, " "))
}

// TestPaths: b shares traffic between c and d, and d loses every fourth packet.
//
//	        c
//	       / \
//	a --- b   e
//	       \ /
//	        d
func TestPaths(t *testing.T) {
	n := start(t, map[string]string{
		"a": connected(1, 12) + via(35, "12/2") + via(45, "12/2"),
		"b": connected(2, 12, 23, 24) + via(35, "23/3", "24/4"),
		"c": connected(3, 23, 35) + via(12, "23/2"),
		"d": connected(4, 24, 45) + via(12, "24/2") + via(35, "45/5"),
		"e": connected(5, 35, 45) + via(12, "35/3"),
	}, link{"a:eth1", "b:eth1"}, link{"b:eth2", "c:eth1"}, link{"b:eth3", "d:eth1"}, link{"c:eth2", "e:eth1"}, link{"d:eth2", "e:eth2"})
	// Nothing listens on port 443 of e, which answers that as well.
	docker(t, "exec", prefix+"d", "nft", `table inet bad {
  chain through { type filter hook forward priority 0; tcp dport 443 tcp sequence & 3 == 0 drop; }
}`)
	type report struct {
		Reached bool
		Hops    []struct {
			Hop            int
			Host           *struct{ Address string }
			Flows          []int
			Lossy          int `json:"lossy_flows"`
			Sent, Received int
		}
	}
	for _, to := range []string{"10.91.35.5", "2001:db8:35::5"} {
		own, good, bad := "10.91.12.1", "10.91.23.3", "10.91.24.4"
		if strings.Contains(to, ":") {
			own, good, bad = "2001:db8:12::1", "2001:db8:23::3", "2001:db8:24::4"
		}
		n.reaches("a", own, to)
		out := n.run("a", "mtr "+to+" paths 16 count 8 | display json")
		var r report
		if err := json.Unmarshal([]byte(out), &r); err != nil || !r.Reached {
			t.Fatalf("%v: %s", err, out)
		}
		seen := map[string]bool{}
		for _, h := range r.Hops {
			if h.Hop != 2 || h.Host == nil {
				continue
			}
			seen[h.Host.Address] = true
			lost, flows := h.Sent-h.Received, len(h.Flows)
			if h.Sent != 8*flows || h.Host.Address == good && lost != 0 || h.Host.Address == bad && (lost != 2*flows || h.Lossy != flows) {
				t.Errorf("%s: %+v", to, h)
			}
		}
		if !seen[good] || !seen[bad] || len(seen) != 2 {
			t.Errorf("%s: %s", to, out)
		}
	}
}

// TestPathsInInstance: answers to TCP belong to an instance as well.
func TestPathsInInstance(t *testing.T) {
	n := start(t, map[string]string{
		"a": connected(1, 12) + "routing-instances { red { interface eth1; } }\n",
		"b": connected(2, 12),
	}, link{"a:eth1", "b:eth1"})
	for _, to := range []string{"10.91.12.2", "2001:db8:12::2"} {
		n.shows("a", "mtr "+to+" instance red paths 2 count 3", "Flows to "+to+" with TCP port 443\n", "   3     0")
	}
}
