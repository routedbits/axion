package interfaces

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/testutil"
)

func TestBridge(t *testing.T) {
	n := &fakeNet{tunnels: map[string]netif.Tunnel{}, links: []netif.Link{cable("eth0", "02:00:00:00:00:10"), cable("eth1", "02:00:00:00:00:11"), cable("eth2", "02:00:00:00:00:12")}}
	step := func(text string, want ...string) {
		t.Helper()
		n.log = nil
		if err := apply(t, n, text); err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if !reflect.DeepEqual(n.log, want) {
			t.Errorf("%s:\ngot  %q\nwant %q", text, n.log, want)
		}
	}
	const before = "interfaces { eth1 { mtu 1400; family inet { address 192.0.2.1/24; } } }"
	step(before, "mtu eth1", "up eth1", "add eth1")

	// The card that one is connected through becomes a member.
	const bridge = `interfaces { bridge1 { mtu 1600; bridge { member eth1; member vxlan1; } family inet { address 192.0.2.1/24; } }
  dum0 { family inet { address 10.0.0.1/32; } } vxlan1 { vxlan { vni 7; remote-address 198.51.100.1; local-interface dum0; } } }`
	step(bridge, "create bridge1", "mac bridge1", "mtu bridge1", "up bridge1", "add bridge1",
		"ipv6 false eth1", "mtu eth1", "bridge bridge1 false eth1", "del eth1",
		"create dum0", "up dum0", "add dum0",
		"vni 7 from 10.0.0.1 vxlan1", "remotes [198.51.100.1] vxlan1", "mac vxlan1", "ipv6 false vxlan1", "mtu vxlan1", "bridge bridge1 true vxlan1", "up vxlan1")
	step(bridge) // nothing to do
	if n.maxMACs != 8192 {
		t.Errorf("limit %d", n.maxMACs)
	}

	// Another member changes nothing for the others, not even the MAC address.
	mac := find(n.links, "bridge1").MAC
	more := strings.Replace(bridge, "member eth1;", "member eth1; member eth0 { mac-limit 5; } between-tunnels; mac-limit 100;", 1)
	step(more, "ipv6 false eth0", "mtu eth0", "bridge bridge1 false eth0", "up eth0", "bridge bridge1 false vxlan1")
	if got := find(n.links, "bridge1").MAC; got != mac || mac == "" || n.maxMACs != 100 {
		t.Errorf("MAC address %s, before %s; limit %d", got, mac, n.maxMACs)
	}
	step(before, "ipv6 true eth0", "instance eth0", "ipv6 true eth1", "instance eth1", "ipv6 true vxlan1", "instance vxlan1",
		"up eth0", "delete dum0", "delete bridge1", "delete vxlan1", "mtu eth1", "add eth1")

	// Without a family, it only connects its members.
	step("interfaces { bridge1 { bridge { member eth1; } } }", "create bridge1", "mac bridge1", "ipv6 false bridge1", "up bridge1", "ipv6 false eth1", "mtu eth1", "bridge bridge1 false eth1", "del eth1")
}

// TestInterruptedBridge: a card that did not become a member can have IPv6 again.
func TestInterruptedBridge(t *testing.T) {
	n := &fakeNet{links: []netif.Link{cable("eth1", "02:00:00:00:00:11")}, fail: "bridge "}
	const before = "interfaces { eth1 { family inet6 { address 2001:db8::1/64; } } }"
	if err := apply(t, n, before); err != nil {
		t.Fatal(err)
	}
	if err := apply(t, n, "interfaces { bridge1 { bridge { member eth1; } } }"); err == nil {
		t.Fatal("no error")
	}
	n.fail = ""
	if err := apply(t, n, before); err != nil {
		t.Error(err)
	}
	if n.without["eth1"] || len(find(n.links, "eth1").Addresses) != 1 {
		t.Errorf("no IPv6: %+v", find(n.links, "eth1"))
	}
	n.fail = "bridge "
	_ = apply(t, n, "interfaces { bridge1 { bridge { member eth1; } } }")
	n.fail = ""
	if err := apply(t, n, ""); err != nil || n.without["eth1"] {
		t.Errorf("IPv6 stays off: %v", err)
	}
}

// TestBridgeInContainer: a new process does not know what the last one has connected.
func TestBridgeInContainer(t *testing.T) {
	n := &fakeNet{links: []netif.Link{cable("eth1", "02:00:00:00:00:11")}}
	run := func(text string) {
		t.Helper()
		if err := (Feature{Net: n, SetDHCP: n.setDHCP, Shared: map[string]bool{}}).Apply(t.Context(), parse(t, text)); err != nil {
			t.Fatal(err)
		}
	}
	run("interfaces { bridge1 { bridge { member eth1; } } }")
	run("interfaces { eth1 { family inet6 { address 2001:db8::1/64; } } }")
	if l := find(n.links, "eth1"); find(n.links, "bridge1") != nil || l.Port != nil || n.without["eth1"] || len(l.Addresses) != 1 {
		t.Errorf("the bridge is still there: %+v", n.links)
	}
	n.without["eth1"] = true // by the container runtime
	run("interfaces { eth1 { family inet { address 192.0.2.1/24; } } }")
	if !n.without["eth1"] {
		t.Error("turned IPv6 on that nobody asked for")
	}
	run("interfaces { bridge1 { bridge { member eth1; } family inet { address 192.0.2.1/24; } } }")
	n.without["bridge1"] = true
	run("interfaces { bridge1 { bridge { member eth1; } family inet { address 192.0.2.1/24; } } }")
	run("interfaces { eth1 { family inet { address 192.0.2.1/24; } } }")
	if !n.without["eth1"] {
		t.Error("turned IPv6 on that nobody asked for, after a bridge")
	}
}

// TestBridgeMAC: virtual machines at two sites may have the same first card.
func TestBridgeMAC(t *testing.T) {
	mac := func(cards ...string) string {
		n := &fakeNet{}
		for i, c := range cards {
			n.links = append(n.links, cable(fmt.Sprintf("eth%d", i), c))
		}
		if err := apply(t, n, "interfaces { bridge1 { bridge { member eth1; } } }"); err != nil {
			t.Fatal(err)
		}
		return find(n.links, "bridge1").MAC
	}
	const same, a, b = "52:54:00:12:34:56", "02:00:00:00:00:0a", "02:00:00:00:00:0b"
	first, again, other := mac(same, a), mac(same, a), mac(same, b)
	if first == other {
		t.Error("two routers have the same address in one network")
	}
	if first != again {
		t.Error("the address changes")
	}
}

func TestValidateBridges(t *testing.T) {
	const tunnel = "vxlan1 { vxlan { vni 7; remote-address 198.51.100.1; local-address 10.0.0.1; } } "
	for text, want := range map[string][]string{
		"bridge1 { bridge { member eth2.100; member bond0; } mtu 9000; unit 5 { vlan-id 5; } family inet { dhcp; } } eth2 { mtu 9000; unit 100 { vlan-id 100; } } bond0 { bundle { member eth1; } }": nil,
		"bridge1;":                         {"bridge1: the bridge needs members"},
		"eth0 { bridge { member eth1; } }": {"only bridgeN"},
		"bridge1 { bridge { member vxlan5; member eth2.7; } }":                                                                                                                                          {"member vxlan5 is not configured", "member eth2.7 is not configured"},
		"bridge1 { bridge { member eth0; } } bridge2 { bridge { member eth0; } }":                                                                                                                       {"eth0 is already a member of bridge1"},
		"bridge1 { bridge { member eth0; } } bond0 { bundle { member eth0; } }":                                                                                                                         {"eth0: eth0 is a member of bond0"},
		"bridge1 { bridge { member eth0; } } eth0 { mtu 9000; family inet { dhcp; } unit 1 { vlan-id 1; } }":                                                                                            {"must not have family", "must not have unit", "must not have mtu"},
		"bridge1 { mtu 9000; bridge { member eth2.100; } } eth2 { unit 100 { vlan-id 100; } }":                                                                                                          {"mtu 9000 is larger than that of eth2"},
		"bridge1 { bridge { member vxlan1; } family inet { address 10.0.0.1/24; } } " + tunnel:                                                                                                          {"vxlan1 has its source address on bridge1"},
		"bridge1 { bridge { member vxlan1; } unit 5 { vlan-id 5; family inet { address 10.0.0.1/24; } } } " + tunnel:                                                                                    {"vxlan1 has its source address on bridge1"},
		"bridge1 { bridge { member vxlan1.5; } family inet { address 10.0.0.1/24; } } vxlan1 { mtu 1500; vxlan { vni 7; remote-address 198.51.100.1; local-address 10.0.0.1; } unit 5 { vlan-id 5; } }": {"vxlan1.5 has its source address on bridge1"},
	} {
		t.Run(text, func(t *testing.T) {
			testutil.WantErrors(t, Feature{}.Validate(parse(t, "interfaces { "+text+" }")), want...)
		})
	}
}
