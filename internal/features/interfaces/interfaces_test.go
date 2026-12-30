package interfaces

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jvoss/axion/internal/config"
	"github.com/jvoss/axion/internal/netif"
	"github.com/jvoss/axion/internal/testutil"
)

// fakeNet is an in-memory kernel that logs every change made to it.
type fakeNet struct {
	links   []netif.Link
	tunnels map[string]netif.Tunnel
	log     []string
	fail    string // operation that fails
	listErr error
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
func (f *fakeNet) Delete(n string) error {
	err := f.do("delete", n, func(*netif.Link) {})
	f.links = slices.DeleteFunc(f.links, func(l netif.Link) bool { return l.Name == n })
	return err
}
func (f *fakeNet) SetMTU(n string, m int) error {
	return f.do("mtu", n, func(l *netif.Link) { l.MTU = m })
}
func (f *fakeNet) SetUp(n string, up bool) error {
	return f.do("up", n, func(l *netif.Link) { l.Up = up })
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
func (f *fakeNet) Tunnels() ([]netif.TunnelStatus, error) { return nil, nil }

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

func apply(t *testing.T, n *fakeNet, text string) error {
	t.Helper()
	return Feature{n}.Apply(context.Background(), parse(t, text))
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
	check := func(text string) error { return Feature{n}.Check(context.Background(), parse(t, text)) }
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

func TestValidate(t *testing.T) {
	wg := func(peers string) string {
		return "interfaces { wg0 { wireguard { private-key " + k1 + "; " + peers + " } } }"
	}
	tests := map[string]struct {
		in   string
		want []string
	}{
		"ok":             {full, nil},
		"wrong family":   {"interfaces { eth0 { family inet { address 2001:db8::1/64; } } }", []string{"does not belong"}},
		"multicast":      {"interfaces { eth0 { family inet { address 224.0.0.1/32; } } }", []string{"cannot be assigned"}},
		"duplicate":      {"interfaces { eth0 { family inet { address 192.0.2.1/24; } } eth1 { family inet { address 192.0.2.1/32; } } }", []string{"eth1: address 192.0.2.1 is already used on eth0"}},
		"same LL is ok":  {"interfaces { eth0 { family inet6 { address fe80::1/64; } } eth1 { family inet6 { address fe80::1/64; } } }", nil},
		"small v6 mtu":   {"interfaces { eth0 { mtu 1000; family inet6 { address 2001:db8::1/64; } } }", []string{"1280"}},
		"wg on ethernet": {"interfaces { eth0 { wireguard { private-key " + k1 + "; } } }", []string{"only wgN"}},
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
