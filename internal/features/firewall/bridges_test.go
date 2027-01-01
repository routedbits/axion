package firewall

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/dhcp"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/testutil"
)

const bridged = `interfaces {
  eth1 { family inet { address 10.88.0.1/24; } } eth3 { unit 100 { vlan-id 100; } }
  vxlan10 { vxlan { vni 10; remote-address 10.88.0.2; local-interface eth1; } }
  bridge1 { bridge { member eth2 { mac-limit 5; } member vxlan10; } }
  bridge2 { bridge { member eth3.100; flood-rate 50; } family inet { address 10.91.0.1/24; } } }
`

func TestBridgeRules(t *testing.T) {
	c := parse(t, bridged)
	const want = `	set hosts_eth2 {
		type ether_addr; size 5; flags dynamic,timeout; timeout 5m;
	}
	chain members {
		type filter hook prerouting priority filter; policy accept;
		iifname "eth2" meta pkttype { broadcast, multicast } limit rate over 1000/second burst 1000 packets drop
		iifname "vxlan10" meta pkttype { broadcast, multicast } limit rate over 1000/second burst 1000 packets drop
		iifname "eth3.100" meta pkttype { broadcast, multicast } limit rate over 50/second burst 50 packets drop
		iifname "eth2" update @hosts_eth2 { ether saddr } accept
		iifname "eth2" drop
	}
	chain closed {
		type filter hook input priority filter; policy accept;
		meta ibrname "bridge1" ether type != { 8021q, 8021ad } drop
		meta ibrname "bridge1" ether type 8021q vlan id 0 drop
		meta ibrname "bridge1" ether type 8021ad vlan id 0 drop
	}
`
	if got := renderBridges(c); got != want {
		t.Errorf("got:\n%s", got)
	}
	if got := Render(c); !strings.Contains(got, `iifname { "eth2", "vxlan10", "eth3.100" } drop`) {
		t.Errorf("members speak to the router:\n%s", got)
	}
	if got := renderBridges(parse(t, "")); got != "" {
		t.Errorf("without bridges: %s", got)
	}
}

// TestOldKernel: without bridges, nobody needs support for their rules.
func TestOldKernel(t *testing.T) {
	f := New(func(_ context.Context, stdin string, _ ...string) ([]byte, error) {
		if strings.Contains(stdin, "table bridge") {
			return nil, errors.New("No such file or directory")
		}
		return nil, nil
	})
	if err := f.Apply(t.Context(), parse(t, "")); err != nil {
		t.Error(err)
	}
	if err := f.Apply(t.Context(), parse(t, bridged)); err == nil {
		t.Error("no error although the rules are missing")
	}
	if err := f.Check(t.Context(), parse(t, bridged)); err == nil || !strings.Contains(err.Error(), "module nft_meta_bridge") {
		t.Errorf("the module is not named: %v", err)
	}
}

// site is a router with hosts behind it, each in a network namespace.
type site struct {
	router, hosts *os.File
	firewall      *Feature
}

// TestBridge connects two sites. It needs modules and permissions that the container of
// "make test" does not have; test/e2e has them.
func TestBridge(t *testing.T) {
	testutil.RequireNamespace(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []string{"vxlan", "l2tp_eth", "bridge", "8021q"} {
		if _, err := os.Stat("/sys/module/" + m); err != nil {
			t.Skip("module " + m + " is not loaded")
		}
	}
	runtime.LockOSThread()
	current := func() *os.File {
		f, err := os.Open("/proc/thread-self/ns/net")
		check(err)
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	home := current()
	if err := unix.Unshare(unix.CLONE_NEWNET); errors.Is(err, unix.EPERM) {
		runtime.UnlockOSThread()
		t.Skip("no permission for more network namespaces")
	}
	enter := func(f *os.File) { t.Helper(); check(unix.Setns(int(f.Fd()), unix.CLONE_NEWNET)) }
	enter(home)
	defer func() { enter(home); runtime.UnlockOSThread() }()

	k := netif.Kernel{}
	sites := make([]site, 2)
	for i := range sites {
		for _, f := range []**os.File{&sites[i].router, &sites[i].hosts} {
			check(unix.Unshare(unix.CLONE_NEWNET))
			*f = current()
			enter(home)
		}
		sites[i].firewall = New(nft.Exec)
	}
	// cable connects two namespaces.
	cable := func(a *os.File, nameA string, b *os.File, nameB string) {
		t.Helper()
		at := netlink.NewLinkAttrs()
		at.Name = "tmp1"
		check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: at, PeerName: "tmp2"}))
		for _, x := range []struct {
			tmp, name string
			to        *os.File
		}{{"tmp1", nameA, a}, {"tmp2", nameB, b}} {
			l, err := netlink.LinkByName(x.tmp)
			check(err)
			check(netlink.LinkSetNsFd(l, int(x.to.Fd())))
			enter(x.to)
			l, err = netlink.LinkByName(x.tmp)
			check(err)
			check(netlink.LinkSetName(l, x.name))
			check(k.SetUp(x.name, true))
			enter(home)
		}
	}
	cable(sites[0].router, "eth1", sites[1].router, "eth1")
	cable(sites[0].router, "eth4", sites[1].router, "eth4")
	for i, s := range sites {
		cable(s.router, "eth2", s.hosts, "h2")
		cable(s.router, "eth3", s.hosts, "h3")
		enter(s.hosts)
		for _, v := range []netif.VLANTag{{Parent: "h3", ID: 100}, {Parent: "h2", ID: 30}} {
			v.Protocol = netif.Dot1Q
			check(k.CreateVLAN(fmt.Sprintf("%s.%d", v.Parent, v.ID), v))
			check(k.SetUp(fmt.Sprintf("%s.%d", v.Parent, v.ID), true))
		}
		for name, a := range map[string]string{"h2": "10.90.0.1%d/24", "h3.100": "10.91.0.1%d/24", "h2.30": "10.92.0.1%d/24"} {
			check(k.AddAddress(name, netip.MustParsePrefix(fmt.Sprintf(a, i+1))))
		}
		enter(home)
	}
	config := func(i int, member string) string {
		return fmt.Sprintf(`interfaces {
  eth1 { family inet { address 10.88.0.%[1]d/24; } } eth3 { unit 100 { vlan-id 100; } }
  vxlan10 { vxlan { vni 10; remote-address 10.88.0.%[2]d; local-interface eth1; } }
  l2tp1%[1]d { l2tp { encapsulation ip; remote-address 10.88.0.%[2]d; local-interface eth1; tunnel-id 7%[1]d; remote-tunnel-id 7%[2]d; session-id 7%[1]d; remote-session-id 7%[2]d; } }
  bridge1 { bridge { %[3]s member vxlan10; } }
  bridge3 { bridge { member l2tp2%[1]d; } unit 30 { vlan-id 30; } }
  l2tp2%[1]d { l2tp { encapsulation ip; remote-address 10.88.0.%[2]d; local-interface eth1; tunnel-id 8%[1]d; remote-tunnel-id 8%[2]d; session-id 8%[1]d; remote-session-id 8%[2]d; } }
  bridge2 { bridge { member eth3.100; member l2tp1%[1]d; } family inet { address 10.91.0.%[1]d/24; } } }`, i+1, 2-i, member)
	}
	apply := func(i int, member string) {
		t.Helper()
		enter(sites[i].router)
		defer enter(home)
		c := parse(t, config(i, member))
		for _, err := range (interfaces.Feature{}).Validate(c) {
			t.Fatal(err)
		}
		check(sites[i].firewall.Apply(t.Context(), c))
		check(interfaces.Feature{Net: k, SetDHCP: func([]dhcp.Client) error { return nil }}.Apply(t.Context(), c))
	}
	for i := range sites {
		apply(i, "member eth2;")
		apply(i, "member eth2;") // changes nothing
	}
	// reach sends from the hosts of the first site.
	reach := func(at *os.File, to string, size int) error {
		enter(at)
		server, err := net.ListenPacket("udp", "0.0.0.0:7")
		check(err)
		defer func() { _ = server.Close() }()
		go func() {
			b := make([]byte, 2000)
			for {
				n, from, err := server.ReadFrom(b)
				if err != nil {
					return
				}
				_, _ = server.WriteTo(b[:n], from)
			}
		}()
		enter(sites[0].hosts)
		defer enter(home)
		out, err := net.Dial("udp", to+":7")
		if err != nil {
			return err
		}
		defer func() { _ = out.Close() }()
		for range 15 {
			_, _ = out.Write(make([]byte, size))
			_ = out.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if _, err = out.Read(make([]byte, 2000)); err == nil {
				return nil
			}
		}
		return err
	}
	for _, x := range []struct {
		name, to string
		size     int
	}{{"VXLAN", "10.90.0.12", 1472}, {"VLAN through VXLAN", "10.92.0.12", 1472}, {"L2TP", "10.91.0.12", 1472}} {
		if err := reach(sites[1].hosts, x.to, x.size); err != nil {
			t.Errorf("%s: %v", x.name, err)
		}
	}
	for i, to := range []string{"10.91.0.1", "10.91.0.2"} { // the routers are in the network, too
		if err := reach(sites[i].router, to, 100); err != nil {
			t.Errorf("router %s: %v", to, err)
		}
	}

	links := func() map[string]netif.Link {
		t.Helper()
		enter(sites[0].router)
		defer enter(home)
		l, err := k.Links()
		check(err)
		out := map[string]netif.Link{}
		for _, x := range l {
			out[x.Name] = x
		}
		return out
	}
	l := links()
	if got := l["bridge3.30"].MTU; got != 1500 { // that of the tunnel was smaller for a moment
		t.Errorf("unit of a bridge: MTU %d", got)
	}
	for name, want := range map[string]netif.Port{"eth2": {Bridge: "bridge1"}, "vxlan10": {Bridge: "bridge1", Isolated: true}, "eth3.100": {Bridge: "bridge2"}, "l2tp11": {Bridge: "bridge2", Isolated: true}} {
		want.Forwarding = true
		if p := l[name].Port; p == nil || *p != want || len(l[name].Addresses) > 0 || l[name].MTU != 1500 {
			t.Errorf("%s: %+v, %+v", name, p, l[name])
		}
	}
	// Without an address, the router is not a part of the network, whoever asks.
	if a := l["bridge1"].Addresses; len(a) > 0 {
		t.Errorf("bridge1 has addresses: %v", a)
	}
	mac, err := net.ParseMAC(l["bridge1"].MAC)
	check(err)
	enter(sites[0].hosts)
	h2, err := netlink.LinkByName("h2")
	check(err)
	h3, err := netlink.LinkByName("h3")
	check(err)
	enter(home)
	send := func(card netlink.Link, frames ...[]byte) {
		t.Helper()
		enter(sites[0].hosts)
		defer enter(home)
		const all = 0x0300 // ETH_P_ALL in network order
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, all)
		check(err)
		defer func() { _ = unix.Close(fd) }()
		for _, f := range frames {
			check(unix.Sendto(fd, f, 0, &unix.SockaddrLinklayer{Ifindex: card.Attrs().Index}))
		}
	}
	// udp is a packet to an address that the router has elsewhere.
	udp := func(to net.HardwareAddr, tags ...byte) []byte {
		ip := []byte{0x45, 0, 0, 29, 0, 0, 0, 0, 64, 17, 0, 0, 10, 91, 0, 11, 10, 88, 0, 1}
		sum := uint32(0)
		for i := 0; i < len(ip); i += 2 {
			sum += uint32(ip[i])<<8 | uint32(ip[i+1])
		}
		sum = ^(sum&0xffff + sum>>16)
		ip[10], ip[11] = byte(sum>>8), byte(sum)
		return slices.Concat(to, []byte{2, 0, 0, 7, 7, 7}, tags, []byte{8, 0}, ip, []byte{0, 9, 0, 9, 0, 9, 0, 0, 'x'}, make([]byte, 20))
	}
	enter(sites[0].router)
	server, err := net.ListenPacket("udp4", "10.88.0.1:9")
	check(err)
	defer func() { _ = server.Close() }()
	enter(home)
	arrives := func() bool {
		_ = server.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, _, err := server.ReadFrom(make([]byte, 100))
		return err == nil
	}
	open, err := net.ParseMAC(l["bridge2"].MAC)
	check(err)
	if send(h3, udp(open, 0x81, 0, 0, 100)); !arrives() {
		t.Error("the router has an address on bridge2, but does not answer")
	}
	everybody := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	neighbor := net.HardwareAddr{1, 0x80, 0xc2, 0, 0, 0xe} // bridges do not pass it on
	for name, frame := range map[string][]byte{
		"MAC address":       udp(mac),
		"broadcast":         udp(everybody),
		"tag 0":             udp(mac, 0x81, 0, 0, 0),
		"tags 0, 0":         udp(mac, 0x81, 0, 0, 0, 0x81, 0, 0, 0),
		"service tag 0":     udp(mac, 0x88, 0xa8, 0, 0),
		"LLDP":              udp(neighbor),
		"LLDP, tag 0":       udp(neighbor, 0x81, 0, 0, 0),
		"VLAN without unit": udp(mac, 0x81, 0, 0, 77),
	} {
		if send(h2, frame); arrives() {
			t.Errorf("%s: reached the router through a bridge without an address", name)
		}
	}
	if send(h3, udp(neighbor, 0x81, 0, 0, 100)); arrives() {
		t.Error("came from a member instead of its bridge, past the rules for it")
	}

	macs := func(query func(netif.LearnedMAC) bool) int {
		t.Helper()
		enter(sites[0].router)
		defer enter(home)
		all, err := k.MACs()
		check(err)
		return len(slices.DeleteFunc(all, func(m netif.LearnedMAC) bool { return !query(m) }))
	}
	if macs(func(m netif.LearnedMAC) bool {
		return m.Interface == "vxlan10" && m.Bridge == "bridge1" && m.Remote.String() == "10.88.0.2"
	}) == 0 || macs(func(m netif.LearnedMAC) bool { return m.Interface == "eth2" }) == 0 {
		t.Error("the hosts are not known")
	}

	// frames sends from hosts that do not exist.
	frames := func(to net.HardwareAddr, n int) {
		t.Helper()
		all := make([][]byte, n)
		for i := range all {
			from := []byte{2, 0, 0, 1, byte(i >> 8), byte(i)}
			all[i] = slices.Concat(to, from, []byte{0x88, 0xb5}, make([]byte, 46))
		}
		send(h2, all...)
	}
	nobody := net.HardwareAddr{2, 0, 0, 9, 9, 9}
	apply(0, "mac-limit 20; member eth2;")
	frames(nobody, 200)
	if n := macs(func(m netif.LearnedMAC) bool { return m.Bridge == "bridge1" }); n == 0 || n > 20 {
		t.Errorf("%d hosts in the bridge, the limit is 20", n)
	}
	apply(0, "") // forgets them
	if p := links()["eth2"]; p.Port != nil || p.Up {
		t.Errorf("eth2 is not in the configuration any more: %+v", p)
	}
	apply(0, "member eth2 { mac-limit 5; }")
	frames(nobody, 200)
	if n := macs(func(m netif.LearnedMAC) bool { return m.Interface == "eth2" && m.Bridge != "" }); n == 0 || n > 5 {
		t.Errorf("%d hosts behind eth2, the limit is 5", n)
	}

	apply(0, "member eth2;")
	received := func() uint64 {
		enter(sites[1].hosts)
		defer enter(home)
		l, err := netlink.LinkByName("h2")
		check(err)
		return l.Attrs().Statistics.RxPackets
	}
	before := received()
	frames(everybody, 10000)
	time.Sleep(200 * time.Millisecond)
	if n := received() - before; n < 500 || n > 5000 {
		t.Errorf("%d of 10000 broadcasts arrived, the limit is 1000 per second", n)
	}

	// A second connection makes a loop. Some packets go in circles until it is removed, and
	// that has to be possible.
	for i := range sites {
		apply(i, "member eth2; member eth4;")
	}
	frames(everybody, 20)
	frames(nobody, 20)
	time.Sleep(time.Second)
	start := time.Now()
	for i := range sites {
		apply(i, "member eth2;")
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("it took %v to remove the loop", d)
	}
	// The routers may have learned their own hosts behind the tunnel. That ends once those send
	// something, at the latest when their neighbors ask for them again.
	err = reach(sites[1].hosts, "10.90.0.12", 100)
	for end := time.Now().Add(20 * time.Second); err != nil && time.Now().Before(end); {
		err = reach(sites[1].hosts, "10.90.0.12", 100)
	}
	if err != nil {
		t.Errorf("after the loop: %v", err)
	}
}
