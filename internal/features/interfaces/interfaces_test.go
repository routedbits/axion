package interfaces

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/dhcp"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/internal/vrf"
)

// fakeNet is an in-memory kernel that logs every change made to it.
type fakeNet struct {
	links    []netif.Link
	tunnels  map[string]netif.Tunnel
	log      []string
	fail     string // operation that fails
	listErr  error
	refuses  bool // to negotiate, like a virtual card
	maxMACs  int
	without  map[string]bool // IPv6
	clients  []dhcp.Client
	offloads map[string]netif.Offloads
	marks    map[uint32]string
	receive  bool
}

func (f *fakeNet) setDHCP(c []dhcp.Client) error { f.clients = c; return nil }

func (f *fakeNet) SetAdvertised(n string, routes, addresses bool) error {
	if !routes && !addresses {
		return nil // the default
	}
	return f.do(fmt.Sprintf("advertised routes=%v addresses=%v", routes, addresses), n, func(*netif.Link) {})
}

func (f *fakeNet) do(op string, name string, change func(l *netif.Link)) error {
	entry := op + " " + name
	f.log = append(f.log, entry)
	if f.fail != "" && strings.HasPrefix(entry, f.fail) {
		return errors.New("kernel says no")
	}
	l := find(f.links, name)
	if l == nil {
		return errors.New("no such link " + name)
	}
	change(l)
	return nil
}
func (f *fakeNet) Links() ([]netif.Link, error) {
	out := slices.Clone(f.links)
	for i := range out {
		out[i].Addresses = slices.Clone(out[i].Addresses)
	}
	return out, f.listErr
}
func (f *fakeNet) Create(n, k string) error {
	f.links = append(f.links, netif.Link{Name: n, Kind: k, MTU: 1500})
	return f.do("create", n, func(*netif.Link) {})
}
func (f *fakeNet) CreateVLAN(n string, tag netif.VLANTag) error {
	if find(f.links, tag.Parent) == nil {
		return errors.New("no parent")
	}
	if slices.ContainsFunc(f.links, func(l netif.Link) bool { return l.VLAN != nil && *l.VLAN == tag }) {
		return errors.New("file exists")
	}
	f.links = append(f.links, netif.Link{Name: n, Kind: netif.VLAN, MTU: find(f.links, tag.Parent).MTU, VLAN: &tag})
	return f.do("create "+tag.Protocol, n, func(*netif.Link) {})
}
func (f *fakeNet) CreateCarrier(n, k string, c netif.Carrier) error {
	f.links = append(f.links, netif.Link{Name: n, Kind: k, MTU: 1400, Tunnel: &c})
	return f.do("tunnel to "+c.Remote.String(), n, func(*netif.Link) {})
}
func (f *fakeNet) CreateL2TP(n string, session netif.L2TPSession) error {
	f.links = append(f.links, netif.Link{Name: n, Kind: netif.L2TP, MTU: 1400, MAC: "02:00:00:00:00:99", L2TP: &session})
	return f.do(fmt.Sprintf("session %d from %s", session.SessionID, session.Local), n, func(*netif.Link) {})
}
func (f *fakeNet) CreateVXLAN(n string, s netif.VXLANSegment) error {
	f.links = append(f.links, netif.Link{Name: n, Kind: netif.VXLAN, MTU: 1400, MAC: "02:00:00:00:00:98", VXLAN: &s})
	return f.do(fmt.Sprintf("vni %d from %s", s.VNI, s.Local), n, func(*netif.Link) {})
}
func (f *fakeNet) SetRemotes(n string, remotes []netip.Addr) error {
	if slices.Equal(find(f.links, n).Remotes, remotes) {
		return nil
	}
	return f.do(fmt.Sprint("remotes ", remotes), n, func(l *netif.Link) { l.Remotes = remotes })
}
func (f *fakeNet) CreateInstance(n string) error { return f.Create("vrf-"+n, netif.VRF) }
func (f *fakeNet) SetInstance(n, instance string) error {
	return f.do("instance", n, func(l *netif.Link) { l.Instance, l.Port = instance, nil })
}
func (f *fakeNet) Delete(n string) error {
	err := f.do("delete", n, func(*netif.Link) {})
	for i := range f.links {
		if l := &f.links[i]; l.Member != nil && l.Member.Bond == n {
			l.Member, l.Up, l.MAC = nil, false, l.Hardware.PermanentMAC
		} else if l.Port != nil && l.Port.Bridge == n {
			l.Port = nil
		}
	}
	f.links = slices.DeleteFunc(f.links, func(l netif.Link) bool {
		return l.Name == n || l.VLAN != nil && l.VLAN.Parent == n || l.VXLAN != nil && l.VXLAN.Instance != "" && vrf.Device(l.VXLAN.Instance) == n
	})
	return err
}
func (f *fakeNet) CreateBridge(n string) error {
	f.links = append(f.links, netif.Link{Name: n, Kind: netif.Bridge, MTU: 1500})
	return f.do("create", n, func(*netif.Link) {})
}
func (f *fakeNet) SetMaxMACs(n string, most int) error { // the kernel does not tell it
	if find(f.links, n) == nil {
		return errors.New("no such link")
	}
	f.maxMACs = most
	return nil
}
func (f *fakeNet) SetBridge(n, bridge string, isolated bool) error {
	if l := find(f.links, bridge); l == nil || l.Kind != netif.Bridge {
		return errors.New("no bridge " + bridge)
	}
	return f.do(fmt.Sprintf("bridge %s %v", bridge, isolated), n, func(l *netif.Link) {
		l.Instance, l.Port = "", &netif.Port{Bridge: bridge, Isolated: isolated, Forwarding: true}
	})
}
func (f *fakeNet) SetIPv6(n string, on bool) error {
	if find(f.links, n) == nil {
		return errors.New("no such link")
	}
	if f.without == nil {
		f.without = map[string]bool{}
	}
	if f.without[n] == !on {
		return nil
	}
	f.without[n] = !on
	return f.do(fmt.Sprintf("ipv6 %v", on), n, func(l *netif.Link) {
		if !on {
			l.Addresses = slices.DeleteFunc(l.Addresses, func(p netip.Prefix) bool { return p.Addr().Is6() })
		}
	})
}
func (f *fakeNet) CreateBond(n string, b netif.Bonding) error {
	f.links = append(f.links, netif.Link{Name: n, Kind: netif.Bond, MTU: 1500, Bond: &netif.BondState{Bonding: b}})
	return f.do(fmt.Sprintf("create %+v", b), n, func(*netif.Link) {})
}
func (f *fakeNet) SetMinimum(n string, m int) error {
	return f.do(fmt.Sprintf("minimum %d", m), n, func(l *netif.Link) { l.Bond = &netif.BondState{Bonding: l.Bond.Bonding, Minimum: m} })
}
func (f *fakeNet) Join(n, bond string) error {
	b := find(f.links, bond)
	if b == nil {
		return errors.New("no bond")
	}
	return f.do("join "+bond, n, func(l *netif.Link) {
		if b.MAC == "" {
			b.MAC = l.MAC
		}
		l.Member, l.Up, l.MAC = &netif.Member{Bond: bond}, true, b.MAC
	})
}
func (f *fakeNet) Leave(n string) error {
	return f.do("leave", n, func(l *netif.Link) { l.Member, l.Up, l.MAC = nil, false, l.Hardware.PermanentMAC })
}
func (f *fakeNet) SetMTU(n string, m int) error {
	return f.do("mtu", n, func(l *netif.Link) { l.MTU = m })
}
func (f *fakeNet) SetUp(n string, up bool) error {
	return f.do("up", n, func(l *netif.Link) {
		if l.Up = up; !up { // the kernel removes them
			l.Addresses = slices.DeleteFunc(l.Addresses, func(p netip.Prefix) bool { return p.Addr().Is6() })
		}
	})
}
func (f *fakeNet) SetShaping(n string, rate uint64) error {
	return f.do("shape", n, func(l *netif.Link) {
		l.Shaping = nil
		if rate > 0 {
			l.Shaping = &netif.Shaping{Rate: rate, Classes: make([]netif.ShapingClass, 4)}
		}
	})
}
func (f *fakeNet) SetMAC(n, mac string) error {
	// Like a card that has to go down for it.
	return f.do("mac", n, func(l *netif.Link) {
		l.MAC = mac
		l.Addresses = slices.DeleteFunc(l.Addresses, func(p netip.Prefix) bool { return p.Addr().Is6() })
	})
}
func (f *fakeNet) SetLinkMode(n string, m netif.LinkMode) error {
	if l := find(f.links, n); l == nil || l.Hardware == nil || f.refuses && m.Autoneg {
		return netif.ErrLinkMode
	}
	return f.do("mode", n, func(l *netif.Link) {
		l.Hardware = &netif.Hardware{PermanentMAC: l.Hardware.PermanentMAC, Driver: l.Hardware.Driver, LinkMode: m}
	})
}
func (f *fakeNet) AddAddress(n string, a netip.Prefix) error {
	return f.do("add", n, func(l *netif.Link) { l.Addresses = append(l.Addresses, a) })
}
func (f *fakeNet) DelAddress(n string, a netip.Prefix) error {
	return f.do("del", n, func(l *netif.Link) {
		l.Addresses = slices.DeleteFunc(l.Addresses, func(x netip.Prefix) bool { return x == a })
	})
}
func (f *fakeNet) SetTunnel(n string, t netif.Tunnel) error {
	return f.do("tunnel", n, func(*netif.Link) { f.tunnels[n] = t })
}
func (f *fakeNet) RouteMarks(m map[uint32]string, prune bool) error {
	if prune || f.marks == nil {
		f.marks = map[uint32]string{}
	}
	maps.Copy(f.marks, m)
	return nil
}
func (f *fakeNet) ReceiveFromInstances(on bool) error            { f.receive = on; return nil }
func (f *fakeNet) Tunnels() ([]netif.TunnelStatus, error)        { return nil, nil }
func (*fakeNet) Neighbors() ([]netif.Neighbor, error)            { return nil, nil }
func (*fakeNet) ClearNeighbors(netif.NeighborQuery) (int, error) { return 0, nil }
func (*fakeNet) MACs() ([]netif.LearnedMAC, error)               { return nil, nil }
func (f *fakeNet) SetOffloads(n string, o netif.Offloads) error {
	if o == f.offloads[n] {
		return nil
	}
	return f.do("offload", n, func(*netif.Link) { f.offloads = map[string]netif.Offloads{n: o} })
}
func (*fakeNet) Offloading(string) ([]netif.Offloading, error) { return nil, nil }

func prefixes(s ...string) (out []netip.Prefix) {
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

const (
	k1 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="
	k2 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI="
)

const full = `interfaces {
  eth0 { mtu 9000; family inet { address 192.0.2.1/24; } family inet6 { address 2001:db8::1/64; } }
  dum0 { family inet { address 10.0.0.1/32; } }
  wg0 { wireguard { private-key ` + k1 + `; listen-port 51820;
    peer b { public-key ` + k2 + `; endpoint 198.51.100.1:51820; allowed-ips [ 10.1.0.0/16 ::/0 ]; persistent-keepalive 25; } } }
}`

// TestLinkLocal: the address of the kernel stays, and others only while they are configured.
func TestLinkLocal(t *testing.T) {
	for text, want := range map[string][]netip.Prefix{
		"interfaces { eth0; }": prefixes("fe80::5eff:fe00:5301/64"),
		"interfaces { eth0 { family inet6 { address fe80::2/64; } } }": prefixes("fe80::5eff:fe00:5301/64", "fe80::2/64"),
		"interfaces { eth0 { family inet6 { address fe80::1/64; } } }": prefixes("fe80::5eff:fe00:5301/64", "fe80::1/64"),
	} {
		n := &fakeNet{tunnels: map[string]netif.Tunnel{}, links: []netif.Link{{Name: "eth0", Kind: netif.Ethernet, MTU: 1500, Up: true,
			Addresses: prefixes("fe80::5eff:fe00:5301/64", "fe80::1/64"), Assigned: prefixes("fe80::1/64")}}}
		if err := apply(t, n, text); err != nil || !reflect.DeepEqual(n.links[0].Addresses, want) {
			t.Errorf("%s: %v, %v", text, n.links[0].Addresses, err)
		}
	}
}

// TestKernelAddresses changes addresses in ways in which the kernel may lose them.
func TestKernelAddresses(t *testing.T) {
	testutil.RequireNamespace(t)
	k := netif.Kernel{}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(k.Create("dum8", netif.Dummy))
	defer func() { must(k.Delete("dum8")) }()
	must(k.SetUp("dum8", true))
	get := func() netif.Link {
		t.Helper()
		links, err := k.Links()
		must(err)
		return *find(links, "dum8")
	}
	// The same address as that of the kernel would be, which goes away after the card got
	// another MAC address.
	old := netif.LinkLocal(get().MAC)
	must(k.DelAddress("dum8", old))
	must(k.AddAddress("dum8", old))
	must(k.SetMAC("dum8", "02:00:5e:00:53:08"))
	own := netip.MustParsePrefix("fe80::5eff:fe00:5308/64")
	for _, want := range [][]netip.Prefix{
		{}, prefixes("fe80::1/64", "2001:db8::1/64", "192.0.2.1/24"), prefixes("fe80::1/128", "2001:db8::1/48", "192.0.2.1/25"), prefixes("fe80::1/64"), {},
	} {
		must(Feature{Net: k}.syncAddresses(get(), want))
		got := get().Addresses
		for _, a := range append([]netip.Prefix{own}, want...) {
			if !slices.Contains(got, a) {
				t.Errorf("want %v, got %v", want, got)
			}
		}
		if len(got) != len(want)+1 {
			t.Errorf("want %v, got %v", want, got)
		}
	}
}

// ownAddress is the link-local address that the kernel has made.
func ownAddress(t *testing.T, k netif.Kernel, name string) netip.Prefix {
	t.Helper()
	links, err := k.Links()
	if err != nil {
		t.Fatal(err)
	}
	return netif.LinkLocal(find(links, name).MAC)
}

// TestSmallMTU: the kernel turns IPv6 off, which must not fail the commit.
func TestSmallMTU(t *testing.T) {
	testutil.RequireNamespace(t)
	k := netif.Kernel{}
	if err := k.Create("dum9", netif.Dummy); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = k.Delete("dum9") }()
	if err := errors.Join(k.SetUp("dum9", true), k.DelAddress("dum9", ownAddress(t, k, "dum9"))); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"mtu 1500; family inet6 { address fe80::1/64; address 2001:db8::1/64; }", "mtu 1000;"} {
		c := parse(t, "interfaces { dum9 { "+text+" } }")
		if err := (Feature{Net: k}).configure(c, List(c)[0]); err != nil {
			t.Errorf("%s: %v", text, err)
		}
	}
}

func newKernel() *fakeNet {
	return &fakeNet{tunnels: map[string]netif.Tunnel{}, links: []netif.Link{
		{Name: "eth0", Kind: netif.Ethernet, MTU: 1500, Addresses: prefixes("fe80::1/64", "192.0.2.9/24")},
		{Name: "eth1", Kind: netif.Ethernet, MTU: 1500, Up: true, Addresses: prefixes("203.0.113.1/24")},
		{Name: "dum7", Kind: netif.Dummy, MTU: 1500, Up: true},
	}}
}

func parse(t *testing.T, text string) *config.Node {
	return testutil.Config(t, Feature{}.Schema(), text)
}

func TestInterfacesOfOtherFeatures(t *testing.T) {
	n := &fakeNet{links: []netif.Link{{Name: "vrf-red", Kind: netif.VRF}, {Name: "dns-a", Kind: netif.Dummy}, {Name: "dns-b", Kind: netif.Dummy, Instance: "red"}, {Name: "nat64", Kind: netif.NAT64}, {Name: "nat64-v4", Kind: netif.NAT64, Instance: "red"}, {Name: "dum0", Kind: netif.Dummy}}}
	names := func() (out []string) {
		for _, l := range n.links {
			out = append(out, l.Name)
		}
		return out
	}
	instances := schema.NewList("routing-instances", "x", vrf.NameType)
	apply := func(text string) error {
		return Feature{Net: n, SetDHCP: n.setDHCP}.Apply(t.Context(), testutil.Config(t, append(Feature{}.Schema(), instances), text))
	}
	if err := apply("routing-instances { red; }"); err != nil || !slices.Equal(names(), []string{"vrf-red", "dns-a", "dns-b", "nat64", "nat64-v4"}) {
		t.Error(names(), err)
	}
	// Without its instance, it would end up in the default one.
	if err := apply(""); err != nil || !slices.Equal(names(), []string{"dns-a", "nat64"}) {
		t.Error(names(), err)
	}
}

func apply(t *testing.T, n *fakeNet, text string) error {
	t.Helper()
	return Feature{Net: n, SetDHCP: n.setDHCP}.Apply(context.Background(), parse(t, text))
}

func TestApplyReachesDesiredState(t *testing.T) {
	n := newKernel()
	if err := apply(t, n, full); err != nil {
		t.Fatal(err)
	}
	want := []netif.Link{
		{Name: "eth0", Kind: netif.Ethernet, MTU: 9000, Up: true, Addresses: prefixes("fe80::1/64", "192.0.2.1/24", "2001:db8::1/64")},
		{Name: "eth1", Kind: netif.Ethernet, MTU: 1500, Addresses: []netip.Prefix{}},
		{Name: "dum0", Kind: netif.Dummy, MTU: 1500, Up: true, Addresses: prefixes("10.0.0.1/32")},
		{Name: "wg0", Kind: netif.WireGuard, MTU: 1420, Up: true},
	}
	if !reflect.DeepEqual(n.links, want) {
		t.Errorf("got  %+v\nwant %+v", n.links, want)
	}
	wantTunnel := netif.Tunnel{PrivateKey: k1, ListenPort: 51820, Peers: []netif.Peer{{
		PublicKey: k2, Endpoint: netip.MustParseAddrPort("198.51.100.1:51820"),
		AllowedIPs: prefixes("10.1.0.0/16", "::/0"), Keepalive: 25 * time.Second,
	}}}
	if !reflect.DeepEqual(n.tunnels["wg0"], wantTunnel) {
		t.Errorf("tunnel %+v", n.tunnels["wg0"])
	}
}

func TestApplyIsIdempotent(t *testing.T) {
	n := newKernel()
	if err := apply(t, n, full); err != nil {
		t.Fatal(err)
	}
	n.log = nil
	if err := apply(t, n, full); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(n.log, []string{"tunnel wg0"}) { // the kernel compares tunnels itself
		t.Errorf("second run changed something: %v", n.log)
	}
}

func TestNewAddressIsAddedBeforeOldIsRemoved(t *testing.T) {
	n := newKernel()
	if err := apply(t, n, "interfaces { eth0 { family inet { address 192.0.2.1/24; } } }"); err != nil {
		t.Fatal(err)
	}
	if add, del := slices.Index(n.log, "add eth0"), slices.Index(n.log, "del eth0"); add < 0 || del < add {
		t.Errorf("log: %v", n.log)
	}
}

func TestDisable(t *testing.T) {
	n := newKernel()
	if err := apply(t, n, "interfaces { eth1 { disable; } }"); err != nil {
		t.Fatal(err)
	}
	if find(n.links, "eth1").Up {
		t.Error("eth1 is up")
	}
}

func TestOneFailureDoesNotStopTheOthers(t *testing.T) {
	const text = `interfaces { eth9; eth0 { mtu 1400; family inet { address 192.0.2.1/24; } } eth1 { family inet { address 198.51.100.1/24; } } }`
	for _, op := range []string{"mtu eth0", "up eth0", "add eth0", "del eth0"} {
		n := newKernel()
		n.fail = op
		err := apply(t, n, text)
		if err == nil || !strings.Contains(err.Error(), "eth0: ") || !strings.Contains(err.Error(), "eth9: does not exist") {
			t.Errorf("%s: err = %v", op, err)
		}
		if !slices.Contains(find(n.links, "eth1").Addresses, netip.MustParsePrefix("198.51.100.1/24")) {
			t.Errorf("%s: eth1 was not configured", op)
		}
	}
	for _, op := range []string{"create wg0", "tunnel wg0"} {
		n := newKernel()
		n.fail = op
		if err := apply(t, n, full); err == nil || !strings.Contains(err.Error(), "wg0: ") {
			t.Errorf("%s: err = %v", op, err)
		}
	}
}

func TestCheck(t *testing.T) {
	n := newKernel()
	check := func(text string) error { return Feature{Net: n}.Check(context.Background(), parse(t, text)) }
	if err := check(full); err != nil {
		t.Error(err)
	}
	if err := check("interfaces { eth5; }"); err == nil || !strings.Contains(err.Error(), "eth5 does not exist") {
		t.Errorf("err = %v", err)
	}
	n.listErr = errors.New("no netlink")
	if check(full) == nil || apply(t, n, full) == nil {
		t.Error("list error ignored")
	}
}

func TestMACType(t *testing.T) {
	for _, bad := range []string{"", "x", "02:00:00:00:00", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "02:00:00:00:00:00:00:01"} {
		if _, err := macType.Parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestNames(t *testing.T) {
	for name, ok := range map[string]bool{
		"eth0": true, "eth12": true, "dum0": true, "wg7": true,
		"wg424242420207": true, "wg9999999999999": true, "wg99999999999999": false, "wg01": false, "dum999999999999": true, "dum9999999999999": false, // 15 characters
		"eth": false, "eth01": false, "ETH0": false, "eth10000": false,
		"eth0.100": true, "eth0.4094": true, "eth0.200.100": false, "eth0.s200": false, "eth0.0": true, "eth0.9999": true, "eth0.10000": false, "eth0.": false,
		"eth0.1.2.3": false, "eth0.01": false, "dum0.5": false, "wg0.5": false, "eth0x5": false,
		"enp3s0": false, "ens18": false, "lo": false, "dummy0": false, "wg-office": false, "rename0": false,
	} {
		if _, err := NameType.Parse(name); (err == nil) != ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

const vlans = `interfaces {
  eth0 {
    mtu 9000;
    unit 100 { vlan-tags { outer 0x88A8.200; inner 100; } mtu 8000; family inet { address 192.0.2.5/31; } family inet6 { autoconf; } }
    unit 101 { vlan-tags { outer 0x88a8.200; inner 101; } }
    unit 30 { vlan-id 30; shaping-rate 10m; family inet { dhcp; } }
    unit 0 { vlan-tags { outer 0x88a8.30; } }
    unit 7 { vlan-tags { outer 0x8100.300; inner 100; } }
  }
}`

func TestUnits(t *testing.T) {
	n := newKernel()
	if err := apply(t, n, vlans); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]struct {
		tag netif.VLANTag
		mtu int
	}{
		"eth0.30":   {netif.VLANTag{Parent: "eth0", ID: 30, Protocol: netif.Dot1Q}, 9000},
		"eth0.0":    {netif.VLANTag{Parent: "eth0", ID: 30, Protocol: netif.Dot1AD}, 9000},
		"eth0.s200": {netif.VLANTag{Parent: "eth0", ID: 200, Protocol: netif.Dot1AD}, 9000},
		"eth0.100":  {netif.VLANTag{Parent: "eth0.s200", ID: 100, Protocol: netif.Dot1Q}, 8000},
		"eth0.101":  {netif.VLANTag{Parent: "eth0.s200", ID: 101, Protocol: netif.Dot1Q}, 9000},
		"eth0.q300": {netif.VLANTag{Parent: "eth0", ID: 300, Protocol: netif.Dot1Q}, 9000},
		"eth0.7":    {netif.VLANTag{Parent: "eth0.q300", ID: 100, Protocol: netif.Dot1Q}, 9000},
	} {
		if l := find(n.links, name); l == nil || l.VLAN == nil || *l.VLAN != want.tag || l.MTU != want.mtu || !l.Up {
			t.Errorf("%s: %+v", name, l)
		}
	}
	if len(n.clients) != 1 || n.clients[0].Interface != "eth0.30" {
		t.Errorf("DHCP on %v", n.clients)
	}
	n.log = nil
	if err := apply(t, n, vlans); err != nil || slices.ContainsFunc(n.log, func(s string) bool { return !strings.HasPrefix(s, "advertised") }) {
		t.Errorf("again: %v, %v", n.log, err)
	}

	// Only one of the two inside moves to another outer tag.
	if err := apply(t, n, strings.Replace(vlans, "outer 0x88A8.200", "outer 200", 1)); err != nil {
		t.Fatal(err)
	}
	if find(n.links, "eth0.100").VLAN.Parent != "eth0.q200" || find(n.links, "eth0.101").VLAN.Parent != "eth0.s200" {
		t.Errorf("after the change: %+v", n.links)
	}

	// Nothing works on a card that is down.
	if err := apply(t, n, strings.Replace(vlans, "mtu 9000;", "mtu 9000; disable;", 1)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"eth0.30", "eth0.s200", "eth0.100"} {
		if find(n.links, name).Up {
			t.Errorf("%s is up without the card", name)
		}
	}
	if len(n.clients) != 0 {
		t.Errorf("DHCP on %v", n.clients)
	}

	if err := apply(t, n, "interfaces { eth0; }"); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(n.links, func(l netif.Link) bool { return l.VLAN != nil }) {
		t.Errorf("left over: %+v", n.links)
	}
}

// The kernel does not allow the same tag twice on a card, not even for the
// moment that it takes to swap two of them.
func TestSwappedVLANs(t *testing.T) {
	n := newKernel()
	for _, ids := range [][2]int{{10, 20}, {20, 10}} {
		text := fmt.Sprintf("interfaces { eth0 { unit 1 { vlan-id %d; } unit 2 { vlan-id %d; } } }", ids[0], ids[1])
		if err := apply(t, n, text); err != nil {
			t.Fatal(err)
		}
		if a, b := find(n.links, "eth0.1").VLAN.ID, find(n.links, "eth0.2").VLAN.ID; a != ids[0] || b != ids[1] {
			t.Errorf("IDs %d and %d, want %v", a, b, ids)
		}
	}
}

func TestOuterTag(t *testing.T) {
	for in, want := range map[string]string{
		"200": "200", "0x8100.200": "200", "0x88A8.200": "0x88a8.200",
		"0": "", "4095": "", "0x9100.200": "", "0x88a8.": "", "0x88a8": "", ".5": "", "0x88a8.0x88a8.5": "",
	} {
		if got, err := outerType.Parse(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: got %q, %v", in, got, err)
		}
	}
}

func TestSharedVLANs(t *testing.T) {
	n := newKernel()
	n.links = append(n.links, netif.Link{Name: "eth0.7", Kind: netif.VLAN, VLAN: &netif.VLANTag{Parent: "eth0", ID: 7}})
	f := Feature{Net: n, SetDHCP: n.setDHCP, Shared: map[string]bool{}}
	for _, text := range []string{"interfaces { eth0 { unit 8 { vlan-tags { outer 9; inner 8; } } } }", "interfaces { eth0; }"} {
		if err := f.Apply(context.Background(), parse(t, text)); err != nil {
			t.Fatal(err)
		}
		if find(n.links, "eth0.7") == nil || (find(n.links, "eth0.8") != nil) != strings.Contains(text, "unit 8") {
			t.Errorf("%s: %+v", text, n.links)
		}
	}
}

func TestSharedCards(t *testing.T) {
	n := &fakeNet{links: []netif.Link{
		{Name: "eth0", Kind: netif.Ethernet, MTU: 1500, Up: true, Addresses: prefixes("172.20.20.2/24")},
		{Name: "eth1", Kind: netif.Ethernet, MTU: 1500},
	}}
	f := Feature{Net: n, SetDHCP: n.setDHCP, Shared: map[string]bool{}}
	step := func(text string, eth0, eth1 []netip.Prefix) {
		t.Helper()
		if err := f.Apply(context.Background(), parse(t, text)); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(n.links[0].Addresses, eth0) || !slices.Equal(n.links[1].Addresses, eth1) {
			t.Errorf("addresses %v and %v, want %v and %v", n.links[0].Addresses, n.links[1].Addresses, eth0, eth1)
		}
	}
	theirs, ours := prefixes("172.20.20.2/24"), prefixes("192.0.2.1/24")
	step("interfaces { eth1 { family inet { address 192.0.2.1/24; } } }", theirs, ours)
	step("", theirs, nil) // cleaned up behind ourselves
	n.links[1].Addresses = prefixes("198.51.100.1/24")
	step("", theirs, prefixes("198.51.100.1/24"))
	step("interfaces { eth0 { family inet { address 192.0.2.1/24; } } }", ours, prefixes("198.51.100.1/24"))
}

func TestCard(t *testing.T) {
	const own = "52:54:00:00:00:01"
	auto := netif.LinkMode{Speed: 1000, Duplex: "full", Autoneg: true}
	n := &fakeNet{links: []netif.Link{{
		Name: "eth0", Kind: netif.Ethernet, MTU: 1500, Up: true, MAC: own, Addresses: prefixes("2001:db8::1/64"),
		Hardware: &netif.Hardware{PermanentMAC: own, LinkMode: auto},
	}}}
	step := func(text, mac string, mode netif.LinkMode, log ...string) {
		t.Helper()
		n.log = nil
		if err := apply(t, n, text); err != nil {
			t.Fatal(err)
		}
		if l := n.links[0]; l.MAC != mac || l.Hardware.LinkMode != mode {
			t.Errorf("mac %s mode %+v, want %s %+v", l.MAC, l.Hardware.LinkMode, mac, mode)
		}
		if !slices.Equal(n.log, log) {
			t.Errorf("log %q, want %q", n.log, log)
		}
	}
	const v6 = " family inet6 { address 2001:db8::1/64; } } }"
	step("interfaces { eth0 {"+v6, own, auto)
	fixed := "interfaces { eth0 { mac-address 02-00-00-00-00-AA; speed 100m; duplex half;" + v6
	half := netif.LinkMode{Speed: 100, Duplex: "half"}
	step(fixed, "02:00:00:00:00:aa", half, "mac eth0", "mode eth0", "add eth0") // the lost address is back
	step(fixed, "02:00:00:00:00:aa", half)
	step("interfaces { eth0 { speed 1g;"+v6, own, netif.LinkMode{Speed: 1000, Duplex: "full"}, "mac eth0", "mode eth0", "add eth0")
	step("", own, netif.LinkMode{Autoneg: true}, "mode eth0", "del eth0", "up eth0")

	for _, op := range []string{"mac", "mode"} {
		n.fail, n.links[0].Hardware = op, &netif.Hardware{PermanentMAC: own, LinkMode: auto}
		if err := apply(t, n, fixed); err == nil || !strings.Contains(err.Error(), "eth0: ") {
			t.Errorf("%s: err = %v", op, err)
		}
	}
}

func TestValidate(t *testing.T) {
	wg := func(peers string) string {
		return "interfaces { wg0 { wireguard { private-key " + k1 + "; " + peers + " } } }"
	}
	tests := map[string]struct {
		in   string
		want []string
	}{
		"ok":             {full, nil},
		"vlans":          {vlans, nil},
		"no tag":         {"interfaces { eth0 { unit 5; } }", []string{"eth0: unit 5 needs either vlan-id or vlan-tags"}},
		"both kinds":     {"interfaces { eth0 { unit 5 { vlan-id 5; vlan-tags { outer 5; } } } }", []string{"unit 5 needs either"}},
		"unit of dummy":  {"interfaces { dum0 { unit 5 { vlan-id 5; } } }", []string{"dum0: only ethN, bondN, bridgeN, l2tpN and vxlanN interfaces can have units"}},
		"same tag":       {"interfaces { eth0 { unit 1 { vlan-id 5; } unit 2 { vlan-tags { outer 5; } } } }", []string{"units 1 and 2 have the same VLAN tags"}},
		"same tags":      {"interfaces { eth0 { unit 1 { vlan-tags { outer 5; inner 6; } } unit 2 { vlan-tags { outer 5; inner 6; } } } }", []string{"units 1 and 2 have the same VLAN tags"}},
		"one and two":    {"interfaces { eth0 { unit 1 { vlan-id 5; } unit 2 { vlan-tags { outer 5; inner 6; } } } }", []string{"the only tag of unit 1 is also the outer one of unit 2"}},
		"two and one":    {"interfaces { eth0 { unit 2 { vlan-tags { outer 5; inner 6; } } unit 1 { vlan-id 5; } } }", []string{"the only tag of unit 1 is also the outer one of unit 2"}},
		"different tags": {"interfaces { eth0 { unit 1 { vlan-id 5; } unit 2 { vlan-tags { outer 0x88a8.5; inner 5; } } } eth1 { unit 1 { vlan-id 5; } } }", nil},
		"unit mtu":       {"interfaces { eth0 { unit 5 { vlan-id 5; mtu 1504; } } }", []string{"eth0 unit 5: mtu 1504 is larger than that of eth0, which is 1500"}},
		"unit IPv6 mtu":  {"interfaces { eth0 { mtu 1000; unit 5 { vlan-id 5; family inet6 { autoconf; } } } }", []string{"at least 1280"}},
		"unit address":   {"interfaces { eth0 { family inet { address 192.0.2.1/24; } unit 5 { vlan-id 5; family inet { address 192.0.2.1/24; } } } }", []string{"eth0 unit 5: address 192.0.2.1 is already used on eth0"}},
		"wrong family":   {"interfaces { eth0 { family inet { address 2001:db8::1/64; } } }", []string{"does not belong"}},
		"multicast":      {"interfaces { eth0 { family inet { address 224.0.0.1/32; } } }", []string{"cannot be assigned"}},
		"duplicate":      {"interfaces { eth0 { family inet { address 192.0.2.1/24; } } eth1 { family inet { address 192.0.2.1/32; } } }", []string{"eth1: address 192.0.2.1 is already used on eth0"}},
		"LL twice":       {"interfaces { eth0 { family inet6 { address fe80::1/64; address fe80::1/128; } } }", []string{"fe80::1 is already used on eth0"}},
		"same LL is ok":  {"interfaces { eth0 { family inet6 { address fe80::1/64; } } eth1 { family inet6 { address fe80::1/64; } } }", nil},
		"small v6 mtu":   {"interfaces { eth0 { mtu 1000; family inet6 { address 2001:db8::1/64; } } }", []string{"1280"}},
		"wg on ethernet": {"interfaces { eth0 { wireguard { private-key " + k1 + "; } } }", []string{"only wgN"}},
		"mac on dummy":   {"interfaces { dum0 { mac-address 02:00:00:00:00:01; speed 1g; } }", []string{"mac-address is only", "speed is only"}},
		"lonely duplex":  {"interfaces { eth0 { duplex half; } }", []string{"needs a speed"}},
		"fast half":      {"interfaces { eth0 { speed 10g; duplex half; } }", []string{"half duplex"}},
		"wg without":     {"interfaces { wg0; }", []string{"section is missing"}},
		"same peer key":  {wg("peer a { public-key " + k2 + "; } peer b { public-key " + k2 + "; }"), []string{"same public-key"}},
		"same allowed":   {wg("peer a { allowed-ips 10.0.0.0/8; } peer b { allowed-ips 10.0.0.0/8; }"), []string{"claimed by peers a and b"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			testutil.WantErrors(t, Feature{}.Validate(parse(t, tt.in)), tt.want...)
		})
	}
}

func TestInstances(t *testing.T) {
	f := &fakeNet{tunnels: map[string]netif.Tunnel{}, links: []netif.Link{
		{Name: "eth0", Kind: netif.Ethernet, Up: true, MTU: 1500}, {Name: "vrf-old", Kind: netif.VRF},
		{Name: "eth1", Kind: netif.Ethernet, Up: true, MTU: 1500, Instance: "old"},
	}}
	node := &schema.Node{Name: "routing-instances", Help: "x", Kind: schema.List, Type: vrf.NameType, Children: []*schema.Node{
		{Name: "interface", Help: "x", Kind: schema.LeafList, Type: NameType}}}
	apply := func(text string) {
		t.Helper()
		f.log = nil
		if err := (Feature{Net: f, SetDHCP: f.setDHCP}).Apply(context.Background(), testutil.Config(t, append(Feature{}.Schema(), node), text)); err != nil {
			t.Fatal(err)
		}
	}
	apply("interfaces { eth0; dum0; } routing-instances { red { interface [ eth0 dum0 ]; } }")
	for _, l := range f.links {
		if want := map[string]string{"eth0": "red", "dum0": "red"}[l.Name]; l.Instance != want {
			t.Errorf("%s is in %q", l.Name, l.Instance)
		}
	}
	if find(f.links, "vrf-red") == nil || find(f.links, "vrf-old") != nil {
		t.Errorf("devices %+v", f.links)
	}
	apply("interfaces { eth0; dum0; } routing-instances { red { interface [ eth0 dum0 ]; } }")
	if len(f.log) > 0 {
		t.Errorf("nothing changed, but %v", f.log)
	}
	const twice = "interfaces { eth0 { family inet { address 192.0.2.1/24; } } eth1 { family inet { address 192.0.2.1/24; } } } "
	validate := func(text string) []error {
		return Feature{}.Validate(testutil.Config(t, append(Feature{}.Schema(), node), twice+text))
	}
	testutil.WantErrors(t, validate("routing-instances { red { interface eth0; } }"))
	testutil.WantErrors(t, validate("routing-instances { red { interface eth0; } blue { interface eth1; } }"))
	testutil.WantErrors(t, validate("routing-instances { red { interface [ eth0 eth1 ]; } }"), "eth1: address 192.0.2.1 is already used on eth0")
	apply("interfaces { eth0; }")
	if find(f.links, "vrf-red") != nil || find(f.links, "eth0").Instance != "" {
		t.Errorf("devices %+v", f.links)
	}
}

func TestDynamicAddresses(t *testing.T) {
	v4, v6 := netip.MustParsePrefix("192.0.2.7/24"), netip.MustParsePrefix("2001:db8::7/64")
	n := &fakeNet{links: []netif.Link{{Name: "eth0", Kind: netif.Ethernet, Up: true, MTU: 1500, Addresses: []netip.Prefix{v4, v6}, Dynamic: []netip.Prefix{v4, v6}}}}
	f := Feature{Net: n, SetDHCP: n.setDHCP}
	apply := func(text string) []netip.Prefix {
		t.Helper()
		root := testutil.Config(t, append(f.Schema(), &schema.Node{Name: "routing-instances", Help: "h", Kind: schema.List, Type: vrf.NameType,
			Children: []*schema.Node{{Name: "interface", Help: "h", Kind: schema.LeafList, Type: NameType}}}), text)
		if err := f.Apply(context.Background(), root); err != nil {
			t.Fatal(err)
		}
		return n.links[0].Addresses
	}
	if got := apply("interfaces { eth0 { family inet { dhcp; address 198.51.100.1/24; } family inet6 { autoconf; } } }"); len(got) != 3 {
		t.Errorf("addresses %v", got)
	}
	if !slices.Contains(n.log, "advertised routes=true addresses=true eth0") {
		t.Errorf("log %q", n.log)
	}
	if want := []dhcp.Client{{Interface: "eth0"}}; !reflect.DeepEqual(n.clients, want) {
		t.Errorf("clients %v", n.clients)
	}
	if got := apply("interfaces { eth0 { family inet6 { dhcp; } } }"); !slices.Equal(got, []netip.Prefix{v6}) {
		t.Errorf("addresses %v, the IPv4 lease is not wanted anymore", got)
	}
	if want := []dhcp.Client{{Interface: "eth0", V6: true}}; !reflect.DeepEqual(n.clients, want) || !slices.Contains(n.log, "advertised routes=true addresses=false eth0") {
		t.Errorf("clients %v, log %q", n.clients, n.log)
	}
	if got := apply("interfaces { eth0 { disable; family inet { dhcp; } } }"); len(got) != 0 || len(n.clients) != 0 {
		t.Errorf("disabled: addresses %v, clients %v", got, n.clients)
	}
	testutil.WantErrors(t, Feature{}.Validate(parse(t, "interfaces { dum0 { family inet { dhcp; } } eth0 { family inet { autoconf; } } }")),
		"dum0: dhcp and autoconf are only", "eth0: autoconf is only possible for family inet6")
}

func TestShaping(t *testing.T) {
	k := newKernel()
	f := Feature{Net: k, SetDHCP: func([]dhcp.Client) error { return nil }}
	for _, tt := range []struct {
		conf string
		rate uint64 // of eth0
	}{
		{`interfaces { eth0 { shaping-rate 500m; } }`, 5e8},
		{`interfaces { eth0 { shaping-rate 2.5g; } }`, 25e8},
		{`interfaces { eth0; }`, 0},
		{`interfaces { eth0 { shaping-rate 100k; } }`, 1e5},
		{``, 0},
	} {
		if err := f.Apply(context.Background(), parse(t, tt.conf)); err != nil {
			t.Fatal(err)
		}
		var got uint64
		if s := find(k.links, "eth0").Shaping; s != nil {
			got = s.Rate
		}
		if got != tt.rate {
			t.Errorf("%s: rate %d, want %d", tt.conf, got, tt.rate)
		}
	}
	// An older version has left a queue without classes, in the network of a container.
	find(k.links, "eth0").Shaping = &netif.Shaping{Rate: 5e8}
	if err := f.Apply(t.Context(), parse(t, `interfaces { eth0 { shaping-rate 500m; } }`)); err != nil || find(k.links, "eth0").Shaping.Classes == nil {
		t.Errorf("the old queue stays: %v", err)
	}
	if errs := f.Validate(parse(t, `interfaces { dum0 { shaping-rate 1g; } }`)); len(errs) != 1 {
		t.Errorf("errs = %v", errs)
	}
}

func TestOffload(t *testing.T) {
	n := newKernel()
	const text = "interfaces { eth0 { offload { no-transmit-checksum; queues 4; ring-size 512; } } }"
	for _, tt := range []struct {
		text string
		want netif.Offloads
	}{{text, netif.Offloads{NoTxChecksum: true, Queues: 4, RingSize: 512}}, {"interfaces { eth0 { offload { no-receive-merge; } } }", netif.Offloads{NoRxMerge: true}}, {"interfaces { eth0; }", netif.Offloads{}}, {text, netif.Offloads{NoTxChecksum: true, Queues: 4, RingSize: 512}}, {"", netif.Offloads{}}} {
		if err := apply(t, n, tt.text); err != nil {
			t.Fatal(err)
		}
		if got := n.offloads["eth0"]; got != tt.want {
			t.Errorf("%s: got %+v", tt.text, got)
		}
	}
	// The configuration is from another machine, whose card could do it.
	n = newKernel()
	n.fail = "offload"
	err := apply(t, n, "interfaces { eth0 { offload { queues 4; } family inet { address 192.0.2.1/24; } } }")
	if l := find(n.links, "eth0"); err == nil || !l.Up || !slices.Contains(l.Addresses, netip.MustParsePrefix("192.0.2.1/24")) {
		t.Errorf("%v, and the interface is %+v", err, l)
	}
	testutil.WantErrors(t, Feature{}.Validate(parse(t, "interfaces { dum0 { offload { queues 2; } } }")), "offload is only possible on ethN")
}

// TestSharedAddress: a commit does not take an address away that another router has passed on.
func TestSharedAddress(t *testing.T) {
	shared, old := netip.MustParsePrefix("192.0.2.1/32"), netip.MustParsePrefix("192.0.2.7/32")
	n := &fakeNet{links: []netif.Link{{Name: "eth1", Kind: netif.Ethernet, Up: true, MTU: 1500, Addresses: []netip.Prefix{shared, old}, Dynamic: []netip.Prefix{shared, old}}}}
	c := testutil.Config(t, append(Feature{}.Schema(), schema.NewContainer("protocols", "x", schema.NewContainer("vrrp", "x", schema.NewList("interface", "x", NameType,
		schema.NewList("group", "x", schema.Uint(1, 255), schema.NewLeafList("virtual-address", "x", schema.Address)))))),
		"interfaces { eth1 { family inet { address 192.0.2.2/24; } } } protocols { vrrp { interface eth1 { group 1 { virtual-address 192.0.2.1; } } } }")
	if err := (Feature{Net: n, SetDHCP: n.setDHCP}).Apply(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if l := n.links[0].Addresses; !slices.Contains(l, shared) || slices.Contains(l, old) {
		t.Errorf("%v", l)
	}
}

// TestOuter: the instance and source of the packets that carry a tunnel.
func TestOuter(t *testing.T) {
	node := &schema.Node{Name: "routing-instances", Help: "x", Kind: schema.List, Type: vrf.NameType, Children: []*schema.Node{
		{Name: "interface", Help: "x", Kind: schema.LeafList, Type: NameType}}}
	load := func(settings string) *config.Node {
		return testutil.Config(t, append(Feature{}.Schema(), node), `routing-instances { red { interface [ eth0 dum1 ]; } }
interfaces { eth0 { family inet { address 192.0.2.1/24; } } dum1;
  dum0 { family inet { address 10.0.0.1/32; } family inet6 { address fe80::1/64; address 2001:db8::1/128; } }
  wg0 { wireguard { private-key `+k1+"; "+settings+" } } }")
	}
	for settings, want := range map[string]string{
		"": "", "routing-instance default;": "", "routing-instance red; local-address 192.0.2.1;": "",
		"local-address [ 10.0.0.1 2001:db8::1 ];": "", "local-interface dum0;": "",
		"local-address 192.0.2.1;":                      "local-address 192.0.2.1 is not an address of this router in the default routing instance",
		"routing-instance red; local-address 10.0.0.1;": "local-address 10.0.0.1 is not an address of this router in routing instance red",
		"local-address fe80::1;":                        "is not an address",
		"local-address [ 10.0.0.1 10.0.0.2 ];":          "only one address per family",
		"local-address 10.0.0.1; local-interface dum0;": "exclude each other",
		"routing-instance red; local-interface dum0;":   "local-interface dum0 has no fitting address in routing instance red",
		"routing-instance red; local-interface dum1;":   "no fitting address",
	} {
		errs := Feature{}.Validate(load("listen-port 1; " + settings))
		if want == "" {
			testutil.WantErrors(t, errs)
		} else if len(errs) == 0 || !strings.Contains(errors.Join(errs...).Error(), want) {
			t.Errorf("%s: %v", settings, errs)
		}
	}
	testutil.WantErrors(t, Feature{}.Validate(load("routing-instance red;")), "wg0: listen-port is missing, which all tunnels need if one of them, such as wg0")

	testutil.WantErrors(t, Feature{}.Validate(parse(t, "interfaces { wg0 { wireguard { private-key "+k1+"; listen-port 1; } } wg1 { wireguard { private-key "+k1+"; listen-port 1; } } }")),
		"wg1: listen-port 1 is already used by wg0")
	testutil.WantErrors(t, Feature{}.Validate(parse(t, "interfaces { wg0 { disable; wireguard { private-key "+k1+"; listen-port 1; } } wg1 { wireguard { private-key "+k1+"; listen-port 1; } } }")))

	n := newKernel()
	marks := map[uint32]bool{}
	for _, tt := range []struct {
		settings, instance string
		marked             bool
	}{{"", "", false}, {"local-interface dum0;", "", true}, {"routing-instance red;", "red", true}, {"", "", false}} {
		if err := (Feature{Net: n, SetDHCP: n.setDHCP}).Apply(context.Background(), load("listen-port 1; "+tt.settings)); err != nil {
			t.Fatal(err)
		}
		mark := n.tunnels["wg0"].Mark
		if (mark != 0) != tt.marked || n.marks[mark] != tt.instance || n.receive != (tt.instance != "") || tt.instance == "" && len(n.marks) > 0 {
			t.Errorf("%s: mark %#x, instances %v, receive %v", tt.settings, mark, n.marks, n.receive)
		}
		if tt.marked && marks[mark] {
			t.Errorf("%s: the mark is the same in another instance", tt.settings)
		}
		marks[mark] = true
	}
}

func TestCarrier(t *testing.T) {
	node := &schema.Node{Name: "routing-instances", Help: "x", Kind: schema.List, Type: vrf.NameType, Children: []*schema.Node{
		{Name: "interface", Help: "x", Kind: schema.LeafList, Type: NameType}}}
	const base = `interfaces { eth0 { family inet { address 192.0.2.1/24; } } dum0 { family inet { address 10.0.0.1/32; } family inet6 { address 2001:db8::1/128; } } }
routing-instances { red { interface eth0; } } `
	config := func(text string) *config.Node {
		return testutil.Config(t, append(Feature{}.Schema(), node), base+"interfaces { "+text+" }")
	}
	tunnel := func(name, settings string) string {
		return name + " { family inet6; tunnel { " + settings + " } } "
	}
	for name, tt := range map[string]struct{ in, want string }{
		"v4":                {tunnel("gre1", "remote-address 198.51.100.1; local-interface dum0; key 4294967295;"), ""},
		"v6":                {tunnel("ipip1", "remote-address 2001:db8:1::1; local-interface dum0;"), ""},
		"any source":        {tunnel("gre1", "remote-address 198.51.100.1;"), ""},
		"instance":          {tunnel("gre1", "remote-address 198.51.100.1; local-address 192.0.2.1; routing-instance red;"), ""},
		"two with keys":     {tunnel("gre1", "remote-address 198.51.100.1; key 1;") + tunnel("gre2", "remote-address 198.51.100.1; key 2;"), ""},
		"two instances":     {tunnel("gre1", "remote-address 198.51.100.1;") + tunnel("gre2", "remote-address 198.51.100.1; routing-instance red;"), ""},
		"same ends":         {tunnel("gre1", "remote-address 198.51.100.1;") + tunnel("gre2", "remote-address 198.51.100.1;"), "gre2: the tunnel has the same ends as gre1, which need different keys"},
		"v6 without source": {tunnel("gre1", "remote-address 2001:db8:1::1;"), "needs a local-address"},
		"small":             {"ipip1 { mtu 1000; tunnel { remote-address 198.51.100.1; } }", "needs at least 1280"},
		"small over v6":     {"ipip1 { mtu 1000; tunnel { remote-address 2001:db8:1::1; local-interface dum0; } }", ""},
		"ipip in the default instance and another": {tunnel("ipip1", "remote-address 198.51.100.1;") + tunnel("ipip2", "remote-address 198.51.100.1; routing-instance red;"), "ipip2: ipip1 has the same remote-address"},
		"wrong family":      {tunnel("gre1", "remote-address 198.51.100.1; local-address 2001:db8::1;"), "not of the same family"},
		"no such family":    {tunnel("gre1", "remote-address 2001:db8:1::1; local-interface eth0; routing-instance red;"), "no address of the same family"},
		"other instance":    {tunnel("gre1", "remote-address 198.51.100.1; local-address 192.0.2.1;"), "not an address of this router in the default"},
		"itself":            {tunnel("gre1", "remote-address 10.0.0.1;"), "belongs to this router"},
		"multicast":         {tunnel("gre1", "remote-address 224.0.0.1;"), "cannot be the other end"},
		"key of ipip":       {tunnel("ipip1", "remote-address 198.51.100.1; key 1;"), "only greN interfaces can have a key"},
		"no section":        {"gre1;", "tunnel section is missing"},
		"section of a card": {"eth0 { tunnel { remote-address 198.51.100.1; } }", "only greN and ipipN"},
	} {
		errs := Feature{}.Validate(config(tt.in))
		if tt.want == "" && len(errs) > 0 || tt.want != "" && (len(errs) == 0 || !strings.Contains(errors.Join(errs...).Error(), tt.want)) {
			t.Errorf("%s: %v", name, errs)
		}
	}
	if _, err := NameType.Parse("gre0"); err == nil {
		t.Error("gre0 belongs to the kernel")
	}

	n := newKernel()
	step := func(text string, mtu int, want ...string) {
		t.Helper()
		n.log = nil
		if err := (Feature{Net: n, SetDHCP: n.setDHCP}).Apply(context.Background(), config(text)); err != nil {
			t.Fatal(err)
		}
		got := slices.DeleteFunc(n.log, func(s string) bool { return !strings.HasSuffix(s, " gre1") })
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
		if l := find(n.links, "gre1"); mtu > 0 && (l == nil || l.MTU != mtu || !l.Up) {
			t.Errorf("%s: %+v", text, l)
		}
	}
	step(tunnel("gre1", "remote-address 198.51.100.1;"), 1476, "tunnel to 198.51.100.1 gre1", "mtu gre1", "up gre1")
	step(tunnel("gre1", "remote-address 198.51.100.1;"), 1476)
	step(tunnel("gre1", "remote-address 198.51.100.1; key 5;"), 1472, "delete gre1", "tunnel to 198.51.100.1 gre1", "mtu gre1", "up gre1")
	step(tunnel("gre1", "remote-address 2001:db8:1::1; local-interface dum0;"), 1456, "delete gre1", "tunnel to 2001:db8:1::1 gre1", "mtu gre1", "up gre1")
	step("", 0, "delete gre1")
}

func TestL2TP(t *testing.T) {
	node := &schema.Node{Name: "routing-instances", Help: "x", Kind: schema.List, Type: vrf.NameType, Children: []*schema.Node{
		{Name: "interface", Help: "x", Kind: schema.LeafList, Type: NameType}}}
	const base = `interfaces { eth0 { family inet { address 192.0.2.1/24; } } dum0 { family inet { address 10.0.0.1/32; } family inet6 { address 2001:db8::1/128; } }
  wg0 { family inet { address 10.0.0.2/32; } wireguard { private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; listen-port 51820; } } }
routing-instances { red { interface eth0; } } `
	config := func(text string) *config.Node {
		return testutil.Config(t, append(Feature{}.Schema(), node), "interfaces { "+text+" } "+base)
	}
	// session describes l2tpN with the IDs N and N+100 in tunnel 1, if nothing else is said.
	session := func(n int, settings, more string) string {
		if !strings.Contains(settings, "tunnel-id") {
			settings += " tunnel-id 1; remote-tunnel-id 2;"
		}
		if !strings.Contains(settings, "encapsulation") {
			settings += " encapsulation udp;"
		}
		return fmt.Sprintf("l2tp%d { l2tp { session-id %d; remote-session-id %d; %s } %s } ", n, n, n+100, settings, more)
	}
	const to = "remote-address 198.51.100.1; local-interface dum0; "
	for name, tt := range map[string]struct{ in, want string }{
		"udp":                  {session(1, to+"local-port 5000; remote-port 5001;", "family inet6;"), ""},
		"ip over v6":           {session(1, "remote-address 2001:db8:1::1; local-interface dum0; encapsulation ip;", ""), ""},
		"instance":             {session(1, "remote-address 198.51.100.1; local-address 192.0.2.1; routing-instance red;", ""), ""},
		"like a card":          {session(1, to, "mac-address 02:00:00:00:00:01; shaping-rate 1m; family inet { dhcp; } unit 5 { vlan-id 5; family inet6 { autoconf; } }"), ""},
		"shared tunnel":        {session(1, to, "") + session(2, to, ""), ""},
		"two ends":             {session(1, to, "") + session(2, "remote-address 198.51.100.2; local-interface dum0; tunnel-id 3; remote-tunnel-id 2;", ""), ""},
		"cookies":              {session(1, to+"cookie 0011aaFF; remote-cookie 0011223344556677;", ""), ""},
		"without source":       {session(1, "remote-address 198.51.100.1;", ""), "needs a local-address"},
		"itself":               {session(1, "remote-address 10.0.0.1; local-interface dum0;", ""), "belongs to this router"},
		"ports over ip":        {session(1, to+"encapsulation ip; local-port 5;", ""), "only possible with encapsulation udp"},
		"port of WireGuard":    {session(1, to+"local-port 51820;", ""), "already used by wg0"},
		"port of BFD":          {session(1, to+"local-port 3784;", ""), "needed for DHCP or BFD"},
		"address of another":   {session(1, "remote-address 198.51.100.1; local-address 10.9.9.9;", "") + session(2, to, "family inet { address 10.9.9.9/32; }"), "belongs to l2tp2"},
		"same session":         {session(1, to, "") + strings.Replace(session(2, to+"tunnel-id 3; remote-tunnel-id 4; local-port 5;", ""), "session-id 2;", "session-id 1;", 1), "session-id 1 is already used by l2tp1"},
		"same remote session":  {session(1, to, "") + strings.Replace(session(2, to, ""), "remote-session-id 102;", "remote-session-id 101;", 1), "remote-session-id 101 is already used"},
		"other end, same ID":   {session(1, to, "") + session(2, "remote-address 198.51.100.2; local-interface dum0;", ""), "tunnel-id is that of l2tp1"},
		"same ends, other ID":  {session(1, to, "") + session(2, to+"tunnel-id 3; remote-tunnel-id 4;", ""), "needs the same tunnel-id"},
		"IP, same ends":        {session(1, to+"encapsulation ip;", "") + session(2, to+"encapsulation ip; tunnel-id 3; remote-tunnel-id 4;", ""), ""},
		"speed":                {session(1, to, "speed 1g;"), "speed is only possible on ethN"},
		"no section":           {"l2tp1;", "l2tp section is missing"},
		"section of a card":    {"eth0 { l2tp { " + to + "encapsulation ip; tunnel-id 1; remote-tunnel-id 1; session-id 1; remote-session-id 1; } }", "only l2tpN"},
		"unit with another ID": {session(1, to, "unit 5 { vlan-id 5; } unit 6 { vlan-id 5; }"), "the same VLAN tags"},
	} {
		errs := Feature{}.Validate(config(tt.in))
		if tt.want == "" && len(errs) > 0 || tt.want != "" && (len(errs) == 0 || !strings.Contains(errors.Join(errs...).Error(), tt.want)) {
			t.Errorf("%s: %v", name, errs)
		}
	}
	mtu := func(name, text string) int {
		l := List(config(text))
		return mtuOf(l[slices.IndexFunc(l, func(i Interface) bool { return i.Name == name })])
	}
	for settings, want := range map[string]int{
		to + "encapsulation ip;": 1462,
		to:                       1450,
		to + "cookie 00112233; remote-cookie 0011223344556677; l2-specific-sublayer;": 1438,
		"remote-address 2001:db8:1::1; local-interface dum0; encapsulation ip;":       1442,
		"remote-address 2001:db8:1::1; local-interface dum0; encapsulation udp;":      1430,
	} {
		if got := mtu("l2tp1", session(1, settings, "")); got != want {
			t.Errorf("%s: mtu %d, want %d", settings, got, want)
		}
	}

	for unit, want := range map[string]int{"vlan-id 5;": 1446, "vlan-tags { outer 5; inner 6; }": 1442, "vlan-id 5; mtu 1400;": 1400} {
		if got := mtu("l2tp1.5", session(1, to, "unit 5 { "+unit+" }")); got != want {
			t.Errorf("unit with %s: mtu %d, want %d", unit, got, want)
		}
	}

	n := newKernel()
	step := func(text string, want ...string) {
		t.Helper()
		n.log = nil
		if err := (Feature{Net: n, SetDHCP: n.setDHCP}).Apply(context.Background(), config(text)); err != nil {
			t.Fatal(err)
		}
		got := slices.DeleteFunc(slices.Clone(n.log), func(s string) bool { return !strings.Contains(s, " l2tp") })
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", text, got, want)
		}
	}
	const made, unit = "session 1 from 10.0.0.1 l2tp1", "unit 5 { vlan-id 5; }"
	step(session(1, to, unit), made, "mac l2tp1", "mtu l2tp1", "up l2tp1", "create 802.1q l2tp1.5", "mtu l2tp1.5", "up l2tp1.5")
	// All addresses come first, as one of them may be the source of the tunnel.
	if a, b := slices.Index(n.log, "add wg0"), slices.Index(n.log, made); a < 0 || a > b {
		t.Errorf("no source address yet: %q", n.log)
	}
	step(session(1, to, unit))
	step(session(1, to, unit)+session(2, to, ""), "session 2 from 10.0.0.1 l2tp2", "mac l2tp2", "mtu l2tp2", "up l2tp2")
	step(session(1, to, unit)+session(2, to+"cookie 00112233;", ""), "delete l2tp2", "session 2 from 10.0.0.1 l2tp2", "mac l2tp2", "mtu l2tp2", "up l2tp2")
	step(session(1, to, "")+session(2, to+"cookie 00112233;", ""), "delete l2tp1.5")
	step("", "delete l2tp1", "delete l2tp2")
}

// TestDisabledKeepsAddresses: the kernel drops IPv6 addresses when an interface goes down,
// but tunnels may need them as their source.
func TestDisabledKeepsAddresses(t *testing.T) {
	n := newKernel()
	f := Feature{Net: n, SetDHCP: n.setDHCP}
	for _, disable := range []string{"", "disable;"} {
		if err := f.Apply(context.Background(), testutil.Config(t, Feature{}.Schema(), "interfaces { dum0 { "+disable+" family inet6 { address 2001:db8::1/128; } } }")); err != nil {
			t.Fatal(err)
		}
		if l := find(n.links, "dum0"); !slices.Contains(l.Addresses, netip.MustParsePrefix("2001:db8::1/128")) {
			t.Errorf("%q: %v", disable, l.Addresses)
		}
	}
}

// TestNewSessionAsksAgain: DHCP clients do not notice that their interface was replaced.
func TestNewSessionAsksAgain(t *testing.T) {
	n := newKernel()
	f := Feature{Net: n, SetDHCP: n.setDHCP, StopDHCP: func(match func(string) bool) error {
		for _, name := range []string{"eth0", "l2tp1", "l2tp1.5", "l2tp11"} {
			if match(name) {
				n.log = append(n.log, "stop "+name)
			}
		}
		return nil
	}}
	const text = `interfaces { dum0 { family inet { address 10.0.0.1/32; } } l2tp1 { family inet { dhcp; } unit 5 { vlan-id 5; family inet { dhcp; } }
  l2tp { encapsulation ip; remote-address 198.51.100.1; local-interface dum0; tunnel-id 1; remote-tunnel-id 2; session-id 1; remote-session-id 2; %s } } }`
	for _, step := range []struct {
		more string
		want []string
	}{{"", nil}, {"", nil}, {"cookie 00112233;", []string{"stop l2tp1", "stop l2tp1.5", "delete l2tp1"}}} {
		n.log = nil
		if err := f.Apply(context.Background(), testutil.Config(t, Feature{}.Schema(), fmt.Sprintf(text, step.more))); err != nil {
			t.Fatal(err)
		}
		got := slices.DeleteFunc(slices.Clone(n.log), func(s string) bool { return !strings.HasPrefix(s, "stop ") && !strings.HasPrefix(s, "delete l2tp") })
		if !slices.Equal(got, step.want) {
			t.Errorf("%q: %q, want %q", step.more, got, step.want)
		}
	}
}

func TestVXLAN(t *testing.T) {
	node := &schema.Node{Name: "routing-instances", Help: "x", Kind: schema.List, Type: vrf.NameType, Children: []*schema.Node{
		{Name: "interface", Help: "x", Kind: schema.LeafList, Type: NameType}}}
	const base = `interfaces { eth0 { family inet { address 192.0.2.1/24; } } dum0 { family inet { address 10.0.0.1/32; } family inet6 { address 2001:db8::1/128; } }
  wg0 { wireguard { private-key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; listen-port 51820; } } }
routing-instances { red { interface eth0; } } `
	config := func(text string) *config.Node {
		return testutil.Config(t, append(Feature{}.Schema(), node), "interfaces { "+text+" } "+base)
	}
	network := func(n int, settings, more string) string {
		if !strings.Contains(settings, "local-") {
			settings += " local-interface dum0;"
		}
		return fmt.Sprintf("vxlan%d { vxlan { vni 7; %s } %s } ", n, settings, more)
	}
	const to = "remote-address [ 198.51.100.1 198.51.100.2 ]; "
	const session = "l2tp1 { l2tp { encapsulation udp; remote-address 198.51.100.1; local-interface dum0; local-port 4789; tunnel-id 1; remote-tunnel-id 1; session-id 1; remote-session-id 1; } } "
	for name, tt := range map[string]struct{ in, want string }{
		"IPv4":              {network(1, to, ""), ""},
		"IPv6":              {network(1, "remote-address 2001:db8:1::1;", ""), ""},
		"instance":          {network(1, to+"local-address 192.0.2.1; routing-instance red;", ""), ""},
		"like a card":       {network(1, to, "mac-address 02:00:00:00:00:01; shaping-rate 1m; family inet { dhcp; } unit 5 { vlan-id 5; family inet6 { autoconf; } }"), ""},
		"other port":        {network(1, to, "") + network(2, to+"port 8472;", ""), ""},
		"same number":       {network(1, to, "") + network(2, to, ""), "vni 7 is already used by vxlan1"},
		"both families":     {network(1, "remote-address [ 198.51.100.1 2001:db8:1::1 ];", ""), "not of the same family"},
		"itself":            {network(1, "remote-address [ 198.51.100.1 10.0.0.1 ];", ""), "belongs to this router"},
		"multicast":         {network(1, "remote-address 239.0.0.1;", ""), "cannot be the other end"},
		"source of another": {network(1, to+"local-address 192.0.2.1;", ""), "not an address of this router in the default"},
		"family of source":  {network(1, to+"local-address 2001:db8::1;", ""), "not of the same family"},
		"port of WireGuard": {network(1, to+"port 51820;", ""), "already used by wg0"},
		"default and red":   {network(1, to, "") + strings.Replace(network(2, to+"local-address 192.0.2.1; routing-instance red;", ""), "vni 7", "vni 8", 1), "port 4789 is already used by vxlan1 in another routing instance"},
		"with IPv6":         {network(1, "remote-address 2001:db8:1::1;", "") + strings.Replace(network(2, to+"local-address 192.0.2.1; routing-instance red;", ""), "vni 7", "vni 8", 1), ""},
		"one is disabled":   {network(1, to, "disable;") + strings.Replace(network(2, to+"local-address 192.0.2.1; routing-instance red;", ""), "vni 7", "vni 8", 1), ""},
		"port of L2TP":      {network(1, to, "") + session, "port 4789 is already used by l2tp1"},
		"port of DHCP":      {network(1, to+"port 67;", ""), "needed for DHCP or BFD"},
		"no section":        {"vxlan1;", "vxlan section is missing"},
		"section of a card": {"eth0 { vxlan { vni 1; remote-address 198.51.100.1; } }", "only vxlanN"},
	} {
		errs := Feature{}.Validate(config(tt.in))
		if tt.want == "" && len(errs) > 0 || tt.want != "" && (len(errs) == 0 || !strings.Contains(errors.Join(errs...).Error(), tt.want)) {
			t.Errorf("%s: %v", name, errs)
		}
	}
	for settings, want := range map[string]int{to: 1450, "remote-address 2001:db8:1::1;": 1430} {
		l := List(config(network(1, settings, "unit 5 { vlan-id 5; }")))
		for name, want := range map[string]int{"vxlan1": want, "vxlan1.5": want - 4} {
			if got := mtuOf(l[slices.IndexFunc(l, func(i Interface) bool { return i.Name == name })]); got != want {
				t.Errorf("%s: %s: mtu %d, want %d", settings, name, got, want)
			}
		}
	}

	n := newKernel()
	step := func(text string, want ...string) {
		t.Helper()
		n.log = nil
		if err := (Feature{Net: n, SetDHCP: n.setDHCP}).Apply(context.Background(), config(text)); err != nil {
			t.Fatal(err)
		}
		got := slices.DeleteFunc(slices.Clone(n.log), func(s string) bool { return !strings.Contains(s, " vxlan") })
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", text, got, want)
		}
	}
	const made, more = "vni 7 from 10.0.0.1 vxlan1", "remotes [198.51.100.1 198.51.100.2] vxlan1"
	step(network(1, to, ""), made, more, "mac vxlan1", "mtu vxlan1", "up vxlan1")
	step(network(1, to, ""))
	step(network(1, "remote-address 198.51.100.1;", ""), "remotes [198.51.100.1] vxlan1") // without interrupting others
	step(network(1, to+"port 8472;", ""), "delete vxlan1", made, more, "mac vxlan1", "mtu vxlan1", "up vxlan1")
	step("", "delete vxlan1")
}

// TestVXLANOfGoneInstance: the kernel removes these interfaces together with the instance
// that carries them.
func TestVXLANOfGoneInstance(t *testing.T) {
	node := &schema.Node{Name: "routing-instances", Help: "x", Kind: schema.List, Type: vrf.NameType, Children: []*schema.Node{
		{Name: "interface", Help: "x", Kind: schema.LeafList, Type: NameType}}}
	config := func(text string) *config.Node { return testutil.Config(t, append(Feature{}.Schema(), node), text) }
	const text = `interfaces { eth0 { family inet { address 192.0.2.1/24; } } vxlan1 { vxlan { vni 7; remote-address 198.51.100.1; local-address 192.0.2.1; routing-instance red; } } }
routing-instances { red { interface eth0; } }`
	for name, next := range map[string]string{
		"renamed": strings.ReplaceAll(text, "red", "crimson"),
		"default": strings.Replace(strings.Split(text, "routing-instances")[0], "routing-instance red;", "", 1),
		"gone":    "",
	} {
		n := newKernel()
		for _, step := range []string{text, next} {
			if err := (Feature{Net: n, SetDHCP: n.setDHCP}).Apply(context.Background(), config(step)); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
		if l := find(n.links, "vxlan1"); (l == nil) != (next == "") || find(n.links, "vrf-red") != nil {
			t.Errorf("%s: %+v", name, n.links)
		}
	}
}

// TestSharedVXLAN: the host of a container may have some of its own.
func TestSharedVXLAN(t *testing.T) {
	n := newKernel()
	n.links = append(n.links, netif.Link{Name: "vxlan77", Kind: netif.VXLAN, VXLAN: &netif.VXLANSegment{VNI: 77}})
	f := Feature{Net: n, SetDHCP: n.setDHCP, Shared: map[string]bool{}}
	for _, text := range []string{`interfaces { dum0 { family inet { address 10.0.0.1/32; } } vxlan1 { vxlan { vni 7; remote-address 198.51.100.1; local-interface dum0; } } }`, ""} {
		if err := f.Apply(context.Background(), parse(t, text)); err != nil {
			t.Fatal(err)
		}
		if find(n.links, "vxlan77") == nil || (find(n.links, "vxlan1") == nil) != (text == "") {
			t.Errorf("%q: %+v", text, n.links)
		}
	}
}
