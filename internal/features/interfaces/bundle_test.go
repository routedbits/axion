package interfaces

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/testutil"
)

func cable(name, mac string) netif.Link {
	return netif.Link{Name: name, Kind: netif.Ethernet, MTU: 1500, MAC: mac, Hardware: &netif.Hardware{PermanentMAC: mac, LinkMode: netif.LinkMode{Autoneg: true}}}
}

func TestBundle(t *testing.T) {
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
		for _, l := range n.links {
			if l.Kind == netif.Ethernet && l.Member == nil && l.MAC != l.Hardware.PermanentMAC {
				t.Errorf("%s has the MAC address %s", l.Name, l.MAC)
			}
		}
	}
	step("interfaces { eth1 { family inet { address 192.0.2.1/24; } } }", "up eth1", "add eth1")

	// The card that one is connected through becomes a part of a bundle.
	const bundle = "interfaces { bond0 { bundle { member [ eth1 eth2 ]; lacp-rate fast; } family inet { address 192.0.2.1/24; } unit 7 { vlan-id 7; } } eth2 { description x; speed 1g; } }"
	step(bundle, "create {LACP:true Fast:true Passive:false} bond0", "minimum 1 bond0", "del eth1", "join bond0 eth1", "mode eth2", "join bond0 eth2",
		"up bond0", "add bond0", "create 802.1q bond0.7", "up bond0.7")
	if m := find(n.links, "bond0").MAC; m != "02:00:00:00:00:11" {
		t.Errorf("the MAC address is %s", m)
	}
	step(bundle) // nothing to do
	step(strings.Replace(bundle, "speed 1g", "disable; speed 1g", 1), "up eth2")

	// The MAC address leaves with its card.
	step("interfaces { bond0 { bundle { member [ eth2 eth0 ]; lacp-rate fast; minimum-members 2; } family inet { address 192.0.2.1/24; } } eth2 { speed 1g; } }",
		"leave eth1", "delete bond0.7", "minimum 2 bond0", "up eth2", "join bond0 eth0", "mac bond0")
	// Another way to work needs a new bundle.
	step("interfaces { bond0 { mac-address 02:00:00:00:00:99; bundle { member eth0; no-lacp; } } }",
		"leave eth2", "mode eth2", "delete bond0", "create {LACP:false Fast:false Passive:false} bond0", "minimum 1 bond0", "join bond0 eth0", "mac bond0", "up bond0")
	step("interfaces { eth0 { family inet { address 192.0.2.1/24; } } }", "leave eth0", "delete bond0", "up eth0", "add eth0")
}

// TestVirtualMember: some virtual cards do not know their speed, and the kernel refuses to
// speak LACP with them.
func TestVirtualMember(t *testing.T) {
	for options, want := range map[string]netif.LinkMode{"": {Speed: 10000, Duplex: "full"}, "no-lacp;": {}} {
		card := cable("eth0", "02:00:00:00:00:10")
		card.Hardware.Driver, card.Hardware.LinkMode = "virtio_net", netif.LinkMode{}
		n := &fakeNet{tunnels: map[string]netif.Tunnel{}, links: []netif.Link{card}, refuses: true}
		for range 2 {
			if err := apply(t, n, "interfaces { bond0 { bundle { member eth0; "+options+" } } }"); err != nil {
				t.Fatal(err)
			}
		}
		if got := find(n.links, "eth0").Hardware.LinkMode; got != want {
			t.Errorf("%q: %+v, want %+v", options, got, want)
		}
	}
}

// TestMemberOffload: what a card does for the processors belongs to the card, in a bundle too.
func TestMemberOffload(t *testing.T) {
	const alone, member = "interfaces { eth0 { offload { queues 2; } } }", "interfaces { bond0 { bundle { member [ eth0 eth1 ]; } } eth0 { description x; %s } }"
	n := &fakeNet{tunnels: map[string]netif.Tunnel{}, links: []netif.Link{cable("eth0", "02:00:00:00:00:10"), cable("eth1", "02:00:00:00:00:11")}}
	for _, tt := range []struct {
		text string
		want netif.Offloads
	}{{alone, netif.Offloads{Queues: 2}}, {fmt.Sprintf(member, ""), netif.Offloads{}}, {fmt.Sprintf(member, "offload { queues 4; }"), netif.Offloads{Queues: 4}}, {"", netif.Offloads{}}} {
		if err := apply(t, n, tt.text); err != nil {
			t.Fatal(err)
		}
		if got := n.offloads["eth0"]; got != tt.want {
			t.Errorf("%s: %+v", tt.text, got)
		}
	}
	// It is no reason to do without the cable.
	n.fail = "offload eth0"
	testutil.WantErrors(t, []error{apply(t, n, fmt.Sprintf(member, "offload { queues 4; }"))}, "member eth0")
	if find(n.links, "eth0").Member == nil {
		t.Error("the card is not in the bundle")
	}
}

func TestBrokenMember(t *testing.T) {
	n := &fakeNet{tunnels: map[string]netif.Tunnel{}, fail: "join bond0 eth0", links: []netif.Link{cable("eth0", "02:00:00:00:00:10"), cable("eth1", "02:00:00:00:00:11")}}
	err := apply(t, n, "interfaces { bond0 { bundle { member [ eth0 eth1 ]; } family inet { address 192.0.2.1/24; } } }")
	if err == nil || !strings.Contains(err.Error(), "member eth0: kernel says no") || !slices.Contains(n.log, "join bond0 eth1") || !slices.Contains(n.log, "add bond0") {
		t.Errorf("%v, %q", err, n.log)
	}
	if err := (Feature{Net: n}).Check(t.Context(), parse(t, "interfaces { bond0 { bundle { member eth7; } } }")); err == nil || !strings.Contains(err.Error(), "bond0: eth7 does not exist") {
		t.Errorf("%v", err)
	}
}

// TestUncleanMember: what could not be removed from a card is tried again.
func TestUncleanMember(t *testing.T) {
	card := cable("eth0", "02:00:00:00:00:10")
	card.Addresses = prefixes("192.0.2.1/24")
	n := &fakeNet{tunnels: map[string]netif.Tunnel{}, fail: "del eth0", links: []netif.Link{card}}
	const text = "interfaces { bond0 { bundle { member eth0; } } }"
	if err := apply(t, n, text); err == nil || find(n.links, "eth0").Member != nil {
		t.Errorf("joined with an address: %v", err)
	}
	n.fail = ""
	if err := apply(t, n, text); err != nil || find(n.links, "eth0").Member == nil || len(find(n.links, "eth0").Addresses) > 0 {
		t.Errorf("%+v, %v", find(n.links, "eth0"), err)
	}
}

// TestNewBundleAsksAgain: DHCP clients do not notice that an interface was replaced.
func TestNewBundleAsksAgain(t *testing.T) {
	n := &fakeNet{tunnels: map[string]netif.Tunnel{}, links: []netif.Link{cable("eth0", "02:00:00:00:00:10"), cable("eth1", "02:00:00:00:00:11")}}
	f := Feature{Net: n, SetDHCP: n.setDHCP, StopDHCP: func(match func(string) bool) error {
		for _, name := range []string{"eth1", "bond0", "bond0.5", "bond01"} {
			if match(name) {
				n.log = append(n.log, "stop "+name)
			}
		}
		return nil
	}}
	const text = "interfaces { eth1 { family inet { dhcp; } } bond0 { bundle { member eth0; %s } family inet { dhcp; } unit 5 { vlan-id 5; family inet { dhcp; } } } }"
	for options, want := range map[string][]string{"": nil, "lacp-rate fast;": {"stop bond0", "stop bond0.5", "delete bond0"}} {
		if err := f.Apply(t.Context(), parse(t, strings.Replace(text, "%s", "", 1))); err != nil {
			t.Fatal(err)
		}
		n.log = nil
		if err := f.Apply(t.Context(), parse(t, strings.Replace(text, "%s", options, 1))); err != nil {
			t.Fatal(err)
		}
		if len(n.log) < len(want) || !slices.Equal(n.log[:len(want)], want) || want == nil && len(n.log) > 0 {
			t.Errorf("%q: %q, want %q", options, n.log, want)
		}
	}
}

func TestValidateBundles(t *testing.T) {
	for text, want := range map[string][]string{
		"bond0 { bundle { member [ eth0 eth1 ]; minimum-members 2; } family inet { dhcp; } } eth0 { description x; speed 1g; }": nil,
		"bond0;":                           {"needs 1 to 16 members"},
		"eth0 { bundle { member eth1; } }": {"only bondN"},
		"bond0 { bundle { member eth0; minimum-members 2; } speed 1g; }":                                   {"there are only 1", "speed is only possible on ethN"},
		"bond0 { bundle { member eth0; no-lacp; minimum-members 1; } } bond1 { bundle { member eth0; } }":  {"have no effect with no-lacp", "already a member of bond0"},
		"bond0 { bundle { member eth0; } } eth0 { mtu 9000; family inet { dhcp; } unit 1 { vlan-id 1; } }": {"must not have family", "must not have unit", "must not have mtu"},
	} {
		t.Run(text, func(t *testing.T) {
			testutil.WantErrors(t, Feature{}.Validate(parse(t, "interfaces { "+text+" }")), want...)
		})
	}
}

// TestBundleInContainer: a new process does not know what the last one has made, such as
// before the end of "commit confirmed".
func TestBundleInContainer(t *testing.T) {
	n := &fakeNet{links: []netif.Link{cable("eth1", "02:00:00:00:00:11"), cable("eth2", "02:00:00:00:00:12")}}
	run := func(text string) {
		t.Helper()
		if err := (Feature{Net: n, SetDHCP: n.setDHCP, Shared: map[string]bool{}}).Apply(t.Context(), parse(t, text)); err != nil {
			t.Fatal(err)
		}
	}
	const alone = "interfaces { eth1 { family inet { address 192.0.2.1/24; } } }"
	run("interfaces { bond0 { bundle { member eth1; } family inet { address 192.0.2.1/24; } } }")
	run(alone)
	if l := find(n.links, "eth1"); find(n.links, "bond0") != nil || l.Member != nil || len(l.Addresses) != 1 {
		t.Errorf("the bundle is still there with the same address: %+v", n.links)
	}
	// One with other cards belongs to the host.
	run("interfaces { bond0 { bundle { member [ eth1 eth2 ]; } } }")
	_ = (Feature{Net: n, SetDHCP: n.setDHCP, Shared: map[string]bool{}}).Apply(t.Context(), parse(t, alone))
	if find(n.links, "bond0") == nil || find(n.links, "eth2").Member == nil {
		t.Errorf("took a bundle of somebody else apart: %+v", n.links)
	}
}
