//go:build topology

package topology

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

// TestNAT64: the host c has nothing but IPv6, and the server s nothing but IPv4. Packets of
// 1300 bytes are the largest that fit between m and s, and of 1280 between n and c.
//
//	c ---- n ---- r ---- m ---- s
//	  IPv6   IPv6   IPv4   IPv4
func TestNAT64(t *testing.T) {
	v6 := func(name, address string) string {
		return "interfaces { " + name + " { family inet6 { address " + address + "; } } }\n"
	}
	v4 := func(name, address string) string {
		return "interfaces { " + name + " { family inet { address " + address + "; } } }\n"
	}
	static := func(prefix, via string) string {
		return "routing-options { static { " + prefix + " { next-hop " + via + "; } } }\n"
	}
	n := start(t, map[string]string{
		"c": "system { host-name c; }\n" + v6("eth1", "2001:db8:10::5/64") + static("::/0", "2001:db8:10::1"),
		"n": "system { host-name n; }\n" + v6("eth1", "2001:db8:10::1/64") + v6("eth2", "2001:db8:11::2/64") + static("::/0", "2001:db8:11::1") + "interfaces { eth1 { mtu 1280; } }\n",
		"r": "system { host-name r; }\n" + v6("eth1", "2001:db8:11::1/64") + v4("eth2", "192.0.2.1/24") +
			static("2001:db8:10::/64", "2001:db8:11::2") + static("198.51.100.0/24", "192.0.2.2") + static("10.0.0.0/8", "192.0.2.2") + static("203.0.113.0/24", "192.0.2.2") +
			"nat { nat64 { from { source-address 2001:db8:10::/64; interface eth1; } then address 203.0.113.64/30; } }\n",
		"m": "system { host-name m; }\n" + v4("eth1", "192.0.2.2/24") + v4("eth2", "198.51.100.1/24") + static("203.0.113.0/24", "192.0.2.1") + "interfaces { eth2 { mtu 1300; } }\n",
		"s": "system { host-name s; }\n" + v4("eth1", "198.51.100.5/24") + static("0.0.0.0/0", "198.51.100.1"),
	}, link{"c:eth1", "n:eth1"}, link{"n:eth2", "r:eth1"}, link{"r:eth2", "m:eth1"}, link{"m:eth2", "s:eth1"})

	const server = "64:ff9b::198.51.100.5"
	docker(t, "exec", "-d", prefix+"s", "iperf3", "-s")
	n.shows("c", "ping "+server+" count 1", "1 received")
	measure := func(what string, args ...string) {
		t.Helper()
		// It takes a while until the server is ready again.
		n.until(what, func() (bool, string) {
			b, err := exec.Command("docker", append([]string{"exec", prefix + "c", "iperf3", "-c", server, "-t", "2", "-J"}, args...)...).Output()
			var r struct {
				End struct {
					Received struct{ Bytes float64 } `json:"sum_received"`
					Sum      struct {
						Packets float64
						Lost    float64 `json:"lost_percent"`
					}
				}
			}
			if json.Unmarshal(b, &r) != nil || err != nil {
				return false, string(b)
			}
			if len(args) > 0 && args[0] == "-u" { // some are lost until the sender knows what fits
				return r.End.Sum.Packets > 50 && r.End.Sum.Lost < 20, string(b)
			}
			return r.End.Received.Bytes > 1e6, string(b)
		})
	}
	traffic := func() {
		t.Helper()
		measure("TCP to IPv4")
		measure("TCP from IPv4", "-R")
		measure("large packets of UDP to IPv4", "-u", "-b", "1M", "-l", "1400")
		measure("large packets of UDP from IPv4", "-u", "-b", "1M", "-l", "1400", "-R")
	}
	traffic()
	// A hop behind the translation answers with its own address.
	n.shows("c", "traceroute "+server, "64:ff9b::c000:202", "64:ff9b::c633:6405")
	n.shows("r", "show nat64 clients", "2001:db8:10::5")
	n.shows("r", "show nat translations", "2001:db8:10::5", "203.0.113.6")

	// Private addresses are refused, and so are those who are not allowed, and the router.
	n.shows("c", "ping 64:ff9b::10.0.0.1 count 1", "0 received")
	n.shows("c", "ping 64:ff9b::192.0.2.1 count 1", "0 received")
	n.shows("n", "ping "+server+" count 1", "0 received")
	if out := n.run("r", "show nat64"); strings.Contains(out, "private destination        0") || strings.Contains(out, "source not allowed         0") {
		t.Errorf("nothing was refused:\n%s", out)
	}

	// From outside, nothing comes in, and nothing goes round in circles: r has a route for the
	// addresses of the clients that leads back to m, as if somebody had forgotten discard.
	dropped := func(reason string) uint64 {
		t.Helper()
		var s struct {
			Unsolicited uint64 `json:"refused_unsolicited"`
			Excess      uint64 `json:"refused_sessions"`
		}
		if err := json.Unmarshal([]byte(n.run("r", "show nat64 | display json")), &s); err != nil {
			t.Fatal(err)
		}
		if reason == "sessions" {
			return s.Excess
		}
		return s.Unsolicited
	}
	docker(t, "exec", prefix+"s", "ip", "address", "add", "240.0.0.77/32", "dev", "eth1")
	for _, x := range []struct{ source, to, what string }{
		{"198.51.100.5", "203.0.113.65", "an address of the clients"},
		{"240.0.0.77", "203.0.113.200", "an invented inside address"},
		{"240.0.0.77", "192.0.2.1", "an invented inside address, to the router itself"},
	} {
		before := dropped("unsolicited")
		b, _ := exec.Command("docker", "exec", prefix+"s", "ping", "-c", "3", "-W", "1", "-I", x.source, x.to).CombinedOutput()
		if got := dropped("unsolicited") - before; got != 3 || !strings.Contains(string(b), " 0 packets received") {
			t.Errorf("%s: %d of 3 were dropped:\n%s", x.what, got, b)
		}
	}

	// The table of neighbors, which all containers of a host share, does not grow with the
	// hosts that a client talks to.
	docker(t, "exec", prefix+"c", "sh", "-c", "for i in $(seq 100 150); do ping -c 1 -W 1 64:ff9b::198.51.100.$i >/dev/null & done; wait")
	for device, family := range map[string]string{"nat64": "-6", "nat64-v4": "-4"} {
		if out := docker(t, "exec", prefix+"r", "ip", family, "neigh", "show", "nud", "noarp", "dev", device); len(strings.Split(strings.TrimSpace(out), "\n")) != 1 {
			t.Errorf("neighbors on %s:\n%s", device, out)
		}
	}

	// A client has only so many sessions, and the others none of its trouble.
	n.configure("r", "set nat nat64 maximum-sessions 5")
	if b, err := exec.Command("docker", "exec", prefix+"c", "timeout", "20", "iperf3", "-c", server, "-t", "1", "-P", "20").CombinedOutput(); err == nil {
		t.Errorf("21 sessions where 5 are allowed:\n%s", b)
	}
	if dropped("sessions") == 0 {
		t.Error("no session was refused")
	}
	n.configure("r", "delete nat nat64 maximum-sessions")

	// Everything is there again after a restart.
	docker(t, "restart", "-t", "5", prefix+"r")
	n.shows("c", "ping "+server+" count 1", "1 received")
	n.shows("r", "show nat64 clients", "2001:db8:10::5")

	// The same between two routing instances.
	n.configure("r", "set routing-instances inside interface eth1", "set routing-instances outside interface eth2",
		"delete routing-options static",
		"set routing-instances inside routing-options static 2001:db8:10::/64 next-hop 2001:db8:11::2",
		"set routing-instances outside routing-options static 198.51.100.0/24 next-hop 192.0.2.2",
		"set nat nat64 routing-instance inside", "set nat nat64 outside-routing-instance outside",
		"delete nat nat64 then address", "set nat nat64 then masquerade")
	n.shows("c", "ping "+server+" count 1", "1 received")
	traffic()
	n.shows("n", "ping "+server+" count 1", "0 received")

	// And nothing is left of it.
	n.configure("r", "delete nat")
	if out := docker(t, "exec", prefix+"r", "sh", "-c", "ip link; nft list tables"); strings.Contains(out, "nat64") {
		t.Errorf("something is left:\n%s", out)
	}
}
