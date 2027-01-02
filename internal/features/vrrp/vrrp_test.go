package vrrp

import (
	"fmt"
	"testing"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/internal/vrrp"
)

const cards = `routing-instances { red { interface eth2; } }
interfaces { eth0; eth1 { family inet { address 192.0.2.2/24; } family inet6 { address 2001:db8::2/64; } unit 5 { vlan-id 5; family inet { address 198.51.100.2/24; } } }
  eth2 { family inet { address 192.0.2.2/24; } } eth3 { family inet { dhcp; } } dum0 { family inet { address 192.0.2.1/32; } } }
`

func parse(t *testing.T, text string) *config.Node {
	t.Helper()
	return testutil.Config(t, append(append(Feature{}.Schema(), interfaces.Feature{}.Schema()...), schema.NewList("routing-instances", "x", schema.Name, schema.NewLeafList("interface", "x", interfaces.NameType))), cards+text)
}

func TestGroups(t *testing.T) {
	var got []vrrp.Group
	f := Feature{Configure: func(l []vrrp.Group) { got = l }}
	apply := func(text string) string {
		t.Helper()
		c := parse(t, text)
		testutil.WantErrors(t, f.Validate(c))
		if err := f.Apply(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%+v", got)
	}
	if s := apply(""); s != "[]" {
		t.Error(s)
	}
	want := "[{Interface:eth1 ID:10 V6:false Instance: Addresses:[192.0.2.10] Priority:100 Interval:1s Preempt:true Delay:0s Track:[] Draining:false}" +
		" {Interface:eth1 ID:10 V6:true Instance: Addresses:[fe80::1 2001:db8::1] Priority:100 Interval:1s Preempt:true Delay:0s Track:[] Draining:false}]"
	if s := apply("protocols { vrrp { interface eth1 { group 10 { virtual-address [ 2001:db8::1 fe80::1 192.0.2.10 ]; } } } }"); s != want {
		t.Errorf("%s\nwant %s", s, want)
	}
	// The address of another interface in another instance is no problem.
	want = "[{Interface:eth2 ID:255 V6:false Instance:red Addresses:[192.0.2.1] Priority:200 Interval:200ms Preempt:true Delay:1m0s Track:[interface eth0 route 0.0.0.0/0] Draining:false}]"
	if s := apply("protocols { vrrp { interface eth2 { group 255 { virtual-address 192.0.2.1; priority 200; advertise-interval 200; preempt-delay 60; track { interface eth0; route 0.0.0.0/0 { priority-cost 20; } } } } } }"); s != want {
		t.Errorf("%s\nwant %s", s, want)
	}
	if got[0].Track[0].Cost != 0 || got[0].Track[1].Cost != 20 {
		t.Errorf("%+v", got[0].Track)
	}
	if s := apply("protocols { vrrp { interface eth1.5 { group 1 { virtual-address 198.51.100.1; no-preempt; } } } }"); got[0].Preempt || got[0].Interface != "eth1.5" {
		t.Error(s)
	}
}

// TestMaintenance: that of the whole router and of an interface is about shared addresses.
func TestMaintenance(t *testing.T) {
	c := parse(t, "protocols { vrrp { interface eth1 { group 10 { virtual-address [ fe80::1 192.0.2.10 ]; } } interface eth2 { group 1 { virtual-address 192.0.2.1; } } } }")
	for _, x := range []struct {
		work []maintenance.Work
		want int // groups that give way
	}{
		{nil, 0},
		{[]maintenance.Work{{Target: maintenance.Target{Neighbor: "192.0.2.3"}}}, 0},
		{[]maintenance.Work{{Target: maintenance.Target{Neighbor: "192.0.2.3"}}, {Restart: &maintenance.Restart{Returning: true}}}, 3},
		{[]maintenance.Work{{Target: maintenance.Target{Interface: "eth1"}}}, 2},
		{[]maintenance.Work{{Target: maintenance.Target{Interface: "eth1"}}, {Target: maintenance.Target{Interface: "eth2"}}}, 3},
		{[]maintenance.Work{{Target: maintenance.Target{Interface: "eth0"}}}, 0},
	} {
		var got []vrrp.Group
		f := Feature{Configure: func(l []vrrp.Group) { got = l }, Maintenance: func() []maintenance.Work { return x.work }}
		if err := f.Apply(t.Context(), c); err != nil || len(got) != 3 {
			t.Fatal(got, err)
		}
		n := 0
		for _, g := range got {
			if g.Draining {
				n++
			}
		}
		if n != x.want {
			t.Errorf("%+v: %+v", x.work, got)
		}
	}
}

func TestValidate(t *testing.T) {
	group := func(ifname, text string) string {
		return "protocols { vrrp { interface " + ifname + " { group 1 { " + text + " } } } }"
	}
	for text, want := range map[string][]string{
		"protocols { vrrp { interface eth1; } }":                                 {"needs a group"},
		group("eth1", ""):                                                        {"needs a virtual-address"},
		group("dum0", "virtual-address 192.0.2.1;"):                              {"only ethN, bondN, bridgeN"},
		group("bond9.5", "virtual-address 192.0.2.1;"):                           {"is not configured"},
		group("eth9", "virtual-address 192.0.2.1;"):                              {"is not configured"},
		group("eth3", "virtual-address 192.0.2.9;"):                              {"not one from DHCP", "not in the network"},
		group("eth1", "virtual-address 192.0.2.1;"):                              {"is the address of this router on dum0"},
		group("eth1", "virtual-address 192.0.2.2;"):                              {"is the address of this router on eth1"},
		group("eth1", "virtual-address [ 192.0.2.0 192.0.2.255 ];"):              {"its broadcast", "its broadcast"},
		group("eth1", "virtual-address 192.0.3.1;"):                              {"not in the network"},
		group("eth1", "virtual-address 2001:db8::1;"):                            {"need a link-local one"},
		group("eth1.5", "virtual-address fe80::1;"):                              {"needs family inet6"},
		group("eth1", "virtual-address [ 224.0.0.1 127.0.0.1 ];"):                {"cannot be", "cannot be"},
		group("eth1", "virtual-address 192.0.2.9; advertise-interval 105;"):      {"steps of 10"},
		group("eth1", "virtual-address 192.0.2.9; no-preempt; preempt-delay 5;"): {"exclude each other"},
		group("eth1", "virtual-address 192.0.2.9; track { interface eth9; }"):    {"track interface eth9: is not configured"},
		"protocols { vrrp { interface eth1 { group 1 { virtual-address 192.0.2.9; } group 2 { virtual-address 192.0.2.9; } } } }": {"has it as well"},
	} {
		t.Run(text, func(t *testing.T) { testutil.WantErrors(t, Feature{}.Validate(parse(t, text)), want...) })
	}
}
