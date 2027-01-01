//go:build e2e

package e2e

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/probe"
	"github.com/routedbits/axion/internal/vrrp"
)

// TestBundle connects two routers by two cables and cuts one, without either of them losing
// the signal of it on both sides.
func TestBundle(t *testing.T) {
	cable := func(n int, mode, router string) []string {
		return []string{"-netdev", fmt.Sprintf("socket,id=cable%d,%s=127.0.0.1:1850%d", n, mode, n), "-device", fmt.Sprintf("virtio-net-pci,netdev=cable%d,mac=52:54:00:00:0%s:0%d", n, router, n)}
	}
	sock := filepath.Join(t.TempDir(), "qmp")
	v1 := boot(t, args(drive(installed(t)), nic("18481"), cable(1, "listen", "1"), cable(2, "listen", "1"), []string{"-qmp", "unix:" + sock + ",server=on,wait=off"})...)
	time.Sleep(time.Second) // the other end connects to it
	v2 := boot(t, args(drive(installed(t)), nic("18482"), cable(1, "connect", "2"), cable(2, "connect", "2"))...)

	// LACP needs 3 seconds to notice the cut. What VRRP sends meanwhile may be lost, so with
	// an interval of a second the gateway could change before.
	const text = `
interfaces { bond0 {
  bundle { member [ eth1 eth2 ]; lacp-rate fast; }
  family inet { address 192.0.2.%[1]d/24; } family inet6 { address 2001:db8::%[1]d/64; }
  unit 5 { vlan-id 5; family inet { address 198.51.100.%[1]d/24; } family inet6 { address 2001:db8:5::%[1]d/64; } }
} }
routing-instances { red { interface bond0.5; } }
routing-options { router-id 10.255.0.%[1]d; autonomous-system 6500%[1]d; }
protocols { bgp { group fabric { type external; peer-as 6500%[2]d; hold-time 9;
  neighbor 192.0.2.%[2]d { family inet; } neighbor 2001:db8::%[2]d { family inet6; } } }
  vrrp { interface bond0.5 { group 1 { virtual-address 198.51.100.9; advertise-interval 2000; } } } }
`
	var routers []*client.Client
	commit := func(c *client.Client, text string) {
		t.Helper()
		check(t, c.Load(ctx, "text", "merge", strings.NewReader(text)))
		check(t, c.Commit(ctx, api.CommitRequest{}))
	}
	for i, v := range []*vm{v1, v2} {
		v.configure(management(fmt.Sprintf("r%d", i+1)))
		routers = append(routers, remote(t, fmt.Sprintf("1848%d", i+1)))
		commit(routers[i], fmt.Sprintf(text, i+1, 2-i))
	}
	r1 := routers[0]
	until := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(patience); time.Now().Before(end); time.Sleep(time.Second) {
			if ok() {
				return
			}
		}
		l, _ := client.Get[[]api.Interface](ctx, r1, "/v1/interfaces", nil)
		t.Fatalf("%s: %+v", what, l)
	}
	sessions := func() (up int, since string) {
		l, err := client.Get[[]bird.Session](ctx, r1, "/v1/bgp/sessions", nil)
		check(t, err)
		for _, s := range l {
			if s.State == "Established" {
				up++
			}
			since += fmt.Sprint(s.Since, " ")
		}
		return up, since
	}
	active := func(want int) func() bool {
		return func() bool {
			l, err := client.Get[[]api.Interface](ctx, r1, "/v1/interfaces", nil)
			check(t, err)
			n := 0
			for _, i := range l {
				if i.Member != nil && i.Member.Active && i.Member.Answered {
					n++
				}
			}
			return n == want
		}
	}
	// shared tells who has the address of the gateway, and how often that has changed.
	shared := func() (states string) {
		for _, c := range routers {
			l, err := client.Get[[]vrrp.Status](ctx, c, "/v1/vrrp", nil)
			check(t, err)
			for _, s := range l {
				states += fmt.Sprint(s.State, " ", s.Changes, " ")
			}
		}
		return states
	}
	until("both members work", active(2))
	until("one gateway", func() bool {
		s := shared()
		return strings.Count(s, "active") == 1 && strings.Count(s, "standby") == 1
	})
	gateway := shared()
	until("BGP", func() bool { n, _ := sessions(); return n == 2 })
	_, before := sessions()

	q := dialQMP(t, sock)
	q.do("set_link", map[string]any{"name": "cable1", "up": false})
	until("one member is left", active(1))
	time.Sleep(12 * time.Second) // longer than BGP waits
	if n, after := sessions(); n != 2 || after != before {
		t.Errorf("the sessions did not survive: %d, %s, %s", n, before, after)
	}
	if s := shared(); s != gateway {
		t.Errorf("the gateway has changed: %s, %s", gateway, s)
	}
	q.do("set_link", map[string]any{"name": "cable1", "up": true})
	until("the member is back", active(2))

	// One less and one more, without an interruption.
	for _, c := range routers {
		check(t, c.Load(ctx, "set", "merge", strings.NewReader("delete interfaces bond0 bundle member eth2")))
		check(t, c.Commit(ctx, api.CommitRequest{}))
	}
	until("one member", active(1))
	for _, c := range routers {
		check(t, c.Rollback(ctx, 1))
		check(t, c.Commit(ctx, api.CommitRequest{}))
	}
	until("both are back", active(2))
	if n, after := sessions(); n != 2 || after != before {
		t.Errorf("the sessions did not survive the commits: %d, %s, %s", n, before, after)
	}
	interfaces, err := client.Get[[]api.Interface](ctx, r1, "/v1/interfaces", nil)
	check(t, err)
	for _, i := range interfaces {
		if b := i.Bundled; b != nil && (b.Partner != "52:54:00:00:02:01" || !b.Fast || b.Passive || b.Minimum != 1) {
			t.Errorf("%s: %+v", i.Name, b)
		}
	}
	for _, target := range []string{"198.51.100.2", "2001:db8:5::2"} {
		answers := 0
		check(t, client.Stream(ctx, r1, "POST", "/v1/probe", nil, api.ProbeRequest{Target: target, Instance: "red", Count: 2, IntervalMS: 200}, func(e api.ProbeEvent) error {
			if e.Result != nil && e.Result.Kind == probe.Reply {
				answers++
			}
			return nil
		}))
		if answers != 2 {
			t.Errorf("%d answers from %s", answers, target)
		}
	}

	// The interface of this very connection becomes a part of a bundle, and comes back.
	check(t, r1.Load(ctx, "set", "merge", strings.NewReader(`delete interfaces eth0
set interfaces bond1 bundle member eth0
set interfaces bond1 bundle no-lacp
set interfaces bond1 family inet address 10.0.2.15/24`)))
	check(t, r1.Commit(ctx, api.CommitRequest{ConfirmMinutes: 1}))
	kind := func(name, kind string) func() bool {
		return func() bool {
			l, err := client.Get[[]api.Interface](ctx, r1, "/v1/interfaces", nil)
			for _, i := range l {
				if i.Name == name && len(i.Addresses) > 0 && i.Kind == kind {
					return err == nil
				}
			}
			return false
		}
	}
	until("reachable through the bundle", kind("bond1", netif.Bundle))
	until("rolled back", kind("eth0", netif.Ethernet))
}
