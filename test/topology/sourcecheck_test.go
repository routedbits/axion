//go:build topology

package topology

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/features/firewall"
)

// TestSourceCheck sends packets from all kinds of addresses through a router, without and
// with a routing instance, whose routes are not the same.
//
//	customer --- eth1 middle eth2 --- other
//	  tenant --- eth3 (red)  eth4 --- far
func TestSourceCheck(t *testing.T) {
	// The networks: 10 is behind the customer, 20 on the other side, 30 is discarded, 40 is
	// unknown, 50 only known in the default instance and 60 only in the other one.
	networks := []int{10, 20, 30, 40, 50, 60}
	host := func(link, number int) string {
		s := fmt.Sprintf(`interfaces { eth1 { family inet { address 10.91.%[1]d.%[2]d/24; } family inet6 { address 2001:db8:%[1]d::%[2]d/64; } } dum0 { family inet {`, link, number)
		for _, x := range networks {
			s += fmt.Sprintf(" address 10.93.%d.1/32;", x)
		}
		s += " } family inet6 {"
		for _, x := range networks {
			s += fmt.Sprintf(" address 2001:db8:93%d::1/128;", x)
		}
		return s + fmt.Sprintf(` } } }
routing-options { static { 0.0.0.0/0 { next-hop 10.91.%[1]d.1; } ::/0 { next-hop 2001:db8:%[1]d::1; } } }`, link)
	}
	routes := func(first, second, own int) string {
		s := "routing-options { static { 10.93.30.0/24 { discard; } 2001:db8:9330::/48 { discard; }"
		for _, x := range [][2]int{{10, first}, {20, second}, {own, second}} {
			s += fmt.Sprintf(" 10.93.%[1]d.0/24 { next-hop 10.91.%[2]d.2; } 2001:db8:93%[1]d::/48 { next-hop 2001:db8:%[2]d::2; }", x[0], x[1])
		}
		return s + " } }\n"
	}
	middle := "system { host-name middle; }\ninterfaces {"
	for i, l := range []int{12, 13, 14, 15} {
		middle += fmt.Sprintf(" eth%[1]d { family inet { address 10.91.%[2]d.1/24; } family inet6 { address 2001:db8:%[2]d::1/64; } }", i+1, l)
	}
	middle += " }\n" + routes(12, 13, 50) + "routing-instances { red { interface [ eth3 eth4 ]; " + routes(14, 15, 60) + "} }\n"
	check := func(mode string) string {
		return fmt.Sprintf("firewall { source-check { interface eth1 { family { inet %[1]s; inet6 %[1]s; } } interface eth3 { family { inet %[1]s; inet6 %[1]s; } } } }", mode)
	}
	for _, x := range []struct {
		mode               string
		customer, instance []int // networks that are dropped
	}{
		{"strict", []int{20, 30, 40, 50, 60}, []int{20, 30, 40, 50, 60}},
		{"loose", []int{30, 40, 60}, []int{30, 40, 50}},
	} {
		t.Run(x.mode, func(t *testing.T) {
			n := start(t, map[string]string{"middle": middle + check(x.mode), "customer": host(12, 2), "other": host(13, 2), "tenant": host(14, 2), "far": host(15, 2)},
				link{"middle:eth1", "customer:eth1"}, link{"middle:eth2", "other:eth1"}, link{"middle:eth3", "tenant:eth1"}, link{"middle:eth4", "far:eth1"})
			// Docker adds a default route, with which all addresses are known.
			n.until("the default routes of Docker are gone", func() (bool, string) {
				const remove = "ip route del default; ip -6 route del default; ip route; ip -6 route"
				out, _ := exec.Command("docker", "exec", prefix+"middle", "sh", "-c", remove+" | grep -v unreachable").CombinedOutput()
				routes := string(out)
				return strings.Contains(routes, "10.93.10.0/24") && !strings.Contains(routes, "default via"), routes
			})
			dropped := func(t *testing.T, term string) uint64 {
				t.Helper()
				var l []firewall.Filter
				if out := n.run("middle", "show firewall source-check | display json"); json.Unmarshal([]byte(out), &l) != nil || len(l) != 1 {
					t.Fatalf("show firewall source-check: %s", out)
				}
				for _, f := range l[0].Terms {
					if f.Name == term {
						return f.Packets
					}
				}
				t.Fatalf("no term %s: %+v", term, l)
				return 0
			}
			for _, side := range []struct {
				router       string
				link, beyond int
			}{{"customer", 12, 13}, {"tenant", 14, 15}} {
				// Also a sign that neighbor discovery and good addresses work.
				n.reaches(side.router, fmt.Sprintf("10.91.%d.2", side.link), fmt.Sprintf("10.91.%d.2", side.beyond))
				n.reaches(side.router, fmt.Sprintf("2001:db8:%d::2", side.link), fmt.Sprintf("2001:db8:%d::2", side.beyond))
			}
			for _, side := range []struct {
				router, card string
				beyond       int
				dropped      []int
			}{{"customer", "eth1", 13, x.customer}, {"tenant", "eth3", 15, x.instance}} {
				for _, family := range []struct{ name, from, to string }{
					{"inet", "10.93.%d.1", fmt.Sprintf("10.91.%d.2", side.beyond)}, {"inet6", "2001:db8:93%d::1", fmt.Sprintf("2001:db8:%d::2", side.beyond)},
				} {
					t.Run(side.router+" "+family.name, func(t *testing.T) {
						t.Parallel()
						term := side.card + "/" + family.name
						for _, network := range networks {
							want := uint64(0)
							if slices.Contains(side.dropped, network) {
								want = 3
							}
							from, before := fmt.Sprintf(family.from, network), dropped(t, term)
							// Whether there is an answer does not matter: it goes elsewhere.
							out, _ := exec.Command("docker", "exec", prefix+side.router, "ping", "-c", "3", "-i", "0.2", "-W", "1", "-I", from, family.to).CombinedOutput()
							if !strings.Contains(string(out), "3 packets transmitted") {
								t.Fatalf("ping from %s: %s", from, out)
							}
							if got := dropped(t, term) - before; got != want {
								t.Errorf("from %s: %d packets dropped, want %d", from, got, want)
							}
						}
					})
				}
			}
		})
	}
}
