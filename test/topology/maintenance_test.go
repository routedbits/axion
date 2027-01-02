//go:build topology

package topology

import (
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/vrf"
)

// TestMaintenance: no packet is lost while the preferred one of two routers is drained, with its sessions closed,
// restarted and returned to service. Nor while only one neighbor of a router is taken out of
// service, or one of its interfaces.
//
//	   b
//	  / \
//	a     d
//	  \ /
//	   c
func TestMaintenance(t *testing.T) {
	for _, instance := range []string{"", "red"} {
		t.Run("instance "+instance, func(t *testing.T) { maintenance(t, instance) })
	}
}

func maintenance(t *testing.T, instance string) {
	session := func(peer, link, pref int) string {
		return fmt.Sprintf(`group to%[1]d { type external; peer-as 6500%[1]d; import IN(pref=%[3]d); export ALL;
  neighbor 10.91.%[2]d.%[1]d; neighbor 2001:db8:%[2]d::%[1]d; }
`, peer, link, pref)
	}
	conf := func(own, link1, link2 int, sessions ...string) string {
		routing := fmt.Sprintf(`routing-options { router-id 10.92.%[1]d.1; autonomous-system 6500%[1]d; forwarding-table { source-address [ 10.92.%[1]d.1 2001:db8:920%[1]d::1 ]; }
  static { 10.92.%[1]d.0/24 { discard; } 2001:db8:920%[1]d::/48 { discard; } } }
protocols { bgp { %[2]s } }
`, own, strings.Join(sessions, ""))
		if instance != "" {
			routing = "routing-instances { " + instance + " { interface [ dum0 eth1 eth2 ]; " + routing + "} }\n"
		}
		return fmt.Sprintf(`system { host-name r%[1]d; }
interfaces {
  dum0 { family inet { address 10.92.%[1]d.1/32; } family inet6 { address 2001:db8:920%[1]d::1/128; } }
  eth1 { family inet { address 10.91.%[2]d.%[1]d/24; } family inet6 { address 2001:db8:%[2]d::%[1]d/64; } }
  eth2 { family inet { address 10.91.%[3]d.%[1]d/24; } family inet6 { address 2001:db8:%[3]d::%[1]d/64; } }
}
policy-options {
  community MAINTENANCE { members graceful-shutdown; }
  policy-statement IN { parameter pref;
    term maintenance { from { community MAINTENANCE; } then { local-preference 0; accept; } }
    term all { then { local-preference $pref; accept; } } }
  policy-statement ALL { term all { from protocol [ static bgp ]; then accept; } }
}
`, own, link1, link2) + routing
	}
	n := start(t, map[string]string{
		"a": conf(1, 12, 13, session(2, 12, 200), session(3, 13, 100)),
		"b": conf(2, 12, 24, session(1, 12, 100), session(4, 24, 100)),
		"c": conf(3, 13, 34, session(1, 13, 100), session(4, 34, 100)),
		"d": conf(4, 24, 34, session(2, 24, 200), session(3, 34, 100)),
	}, link{"a:eth1", "b:eth1"}, link{"a:eth2", "c:eth1"}, link{"b:eth2", "d:eth1"}, link{"c:eth2", "d:eth2"})

	options := ""
	if instance != "" {
		options = " vrf " + instance
	}
	// via waits until both ends use a router for each other.
	via := func(router int) {
		t.Helper()
		for _, x := range []struct {
			at               string
			other, near, eth int
		}{{"a", 4, 10 + router, router - 1}, {"d", 1, 10*router + 4, router - 1}} {
			n.uses(x.at, fmt.Sprintf("10.92.%d.1", x.other)+options, fmt.Sprintf("10.91.%d.%d on eth%d", x.near, router, x.eth))
			n.uses(x.at, fmt.Sprintf("2001:db8:920%d::1", x.other)+options, fmt.Sprintf("2001:db8:%d::%d on eth%d", x.near, router, x.eth))
		}
	}
	n.established("a", 4)
	n.established("d", 4)
	via(2)
	device := ""
	if instance != "" {
		device = "-I " + vrf.Device(instance)
	}
	lost := n.pings("a", device, "10.92.4.1", "2001:db8:9204::1")

	n.request("b", "maintenance start text fans minutes 60")
	via(3)
	n.established("a", 4) // nothing was closed
	n.shows("b", "show maintenance", "Router, draining", "fans", "Until", "10.91.12.1", "2001:db8:24::4")
	n.request("b", "maintenance close-sessions")
	n.established("a", 2)
	n.shows("a", "show bgp neighbor 10.91.12.2"+options+" detail", "fans")
	docker(t, "restart", "-t", "5", prefix+"b")
	n.shows("b", "show maintenance", "Router, sessions closed", "fans", "Down")
	lost("drained and restarted")

	n.request("b", "maintenance stop")
	n.established("a", 4)
	via(2)
	lost("returned to service")

	// A neighbor does not send its routes again yet. Until it does, b may send packets for it to a,
	// which must not send them back. The loop is too short for the pings to always notice.
	n.request("b", "maintenance start")
	via(3)
	docker(t, "exec", prefix+"d", "sh", "-c", "kill -STOP $(pidof bird)")
	docker(t, "exec", "-d", prefix+"b", "axion", "request", "maintenance", "stop")
	n.shows("b", "show maintenance", "Router, returning to service")
	time.Sleep(time.Second)
	n.uses("a", "10.92.4.1"+options, "10.91.13.3 on eth2")
	n.uses("a", "2001:db8:9204::1"+options, "2001:db8:13::3 on eth2")
	docker(t, "exec", prefix+"d", "sh", "-c", "kill -CONT $(pidof bird)")
	n.shows("b", "show maintenance", "None")
	via(2)
	lost("returned with a slow neighbor")

	// All of it with one command.
	n.request("b", "system reboot drain minutes 5 text kernel")
	n.shows("b", "show maintenance", "Router, draining before a restart", "kernel", "Busiest")
	via(3)
	n.established("a", 4)
	n.until("b restarts", func() (bool, string) {
		return docker(t, "inspect", "-f", "{{.State.Running}}", prefix+"b") == "false", "still running"
	})
	lost("drained before the restart")
	docker(t, "start", prefix+"b")
	n.shows("b", "show maintenance", "Router, returning to service", "after the traffic was gone", "4, before 4")
	t.Log(n.run("b", "show maintenance"))
	n.established("a", 4)
	via(3) // not yet
	n.shows("b", "show maintenance", "None")
	via(2)
	lost("returned by itself")

	// Now only the link between b and d. The community goes on to a.
	for _, neighbor := range []string{"10.91.24.2", "2001:db8:24::2"} {
		n.request("d", "maintenance start neighbor "+neighbor+options)
	}
	via(3)
	for _, neighbor := range []string{"10.91.24.2", "2001:db8:24::2"} {
		n.request("d", "maintenance close-sessions neighbor "+neighbor+options)
	}
	n.established("d", 2)
	n.established("a", 4)
	lost("a neighbor is drained")
	for _, neighbor := range []string{"10.91.24.2", "2001:db8:24::2"} {
		n.request("d", "maintenance stop neighbor "+neighbor+options)
	}
	n.shows("d", "show maintenance", "None")
	via(2)
	lost("a neighbor is back")

	// The same with the interface.
	n.request("d", "maintenance start interface eth1")
	via(3)
	n.established("d", 4)
	n.shows("d", "show maintenance", "Interface eth1, draining", "Input:", "10.91.24.2", "2001:db8:24::2")
	n.request("d", "maintenance close-sessions interface eth1")
	n.established("d", 2)
	lost("an interface is drained")
	n.request("d", "maintenance stop interface eth1")
	n.established("d", 4)
	via(2)
	lost("an interface is back")
}

// uses waits until the active route to an address has a next hop. Others are in the list as well.
func (n network) uses(router, to, hop string) {
	n.t.Helper()
	n.until(router+" uses "+hop+" for "+to, func() (bool, string) {
		out := n.run(router, "show route "+to+" detail")
		for path := range strings.SplitSeq(out, "\n\n") {
			if active.MatchString(path) {
				return strings.Contains(path, hop), out
			}
		}
		return false, out
	})
}

var active = regexp.MustCompile(`State: +active\n`)

// request does something that must work.
func (n network) request(router, what string) {
	n.t.Helper()
	if out, err := exec.Command("docker", append([]string{"exec", prefix + router, "axion", "request"}, strings.Fields(what)...)...).CombinedOutput(); err != nil {
		n.t.Fatalf("%s: request %s: %v\n%s", router, what, err, out)
	}
}

// pings sends to some addresses all the time. What it returns checks that everything was answered
// since the last time.
func (n network) pings(router, device string, to ...string) (check func(when string)) {
	n.t.Helper()
	begin := func() {
		for i, a := range to {
			docker(n.t, "exec", "-d", prefix+router, "sh", "-c", fmt.Sprintf("ping -i 0.01 %s %s > /tmp/ping%d 2>&1", device, a, i))
		}
	}
	begin()
	return func(when string) {
		n.t.Helper()
		time.Sleep(time.Second) // more of them after the last change
		docker(n.t, "exec", prefix+router, "sh", "-c", "kill -INT $(pidof ping); sleep 0.5")
		for i, a := range to {
			out := docker(n.t, "exec", prefix+router, "cat", fmt.Sprintf("/tmp/ping%d", i))
			// Not from the statistics: the last one may not have had the time.
			next, missing := 0, []int(nil)
			for line := range strings.Lines(out) {
				_, s, ok := strings.Cut(line, "seq=")
				seq := 0
				if _, err := fmt.Sscan(s, &seq); !ok || err != nil {
					continue
				}
				for ; next < seq; next++ {
					missing = append(missing, next)
				}
				next = seq + 1
			}
			if next < 20 || len(missing) > 0 {
				n.t.Errorf("%s: %d packets to %s, without answer: %v\n%s", when, next, a, missing, out[max(0, len(out)-300):])
			} else {
				n.t.Logf("%s: all of %d packets to %s were answered", when, next, a)
			}
		}
		begin()
	}
}
