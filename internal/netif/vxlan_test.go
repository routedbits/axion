package netif

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestVXLAN sends packets between three routers, each of which is an instance. It would load
// a module into the kernel of the machine, so it only runs if that is there; test/e2e has it.
func TestVXLAN(t *testing.T) {
	k := requireNamespace(t)
	if _, err := os.Stat("/sys/module/vxlan"); err != nil {
		t.Skip("the module for VXLAN is not loaded")
	}
	// Each router has a network namespace, as a kernel has each VNI only once.
	runtime.LockOSThread()
	home := namespace(t)
	if err := unix.Unshare(unix.CLONE_NEWNET); errors.Is(err, unix.EPERM) {
		runtime.UnlockOSThread()
		t.Skip("no permission for more network namespaces")
	}
	enter(t, home)
	defer func() { // also keeps the thread from being used again in the wrong one
		enter(t, home)
		runtime.UnlockOSThread()
	}()
	a := netlink.NewLinkAttrs()
	a.Name = "br-v"
	must(t, netlink.LinkAdd(&netlink.Bridge{LinkAttrs: a})) // the network between them
	defer func() {
		enter(t, home)
		must(t, k.Delete("br-v"))
	}()
	bridge, err := netlink.LinkByName("br-v")
	must(t, err)
	must(t, k.SetUp("br-v", true))
	address := func(name, instance string, prefixes ...string) {
		t.Helper()
		must(t, k.SetInstance(name, instance))
		must(t, k.SetUp(name, true))
		for _, p := range prefixes {
			must(t, k.AddAddress(name, netip.MustParsePrefix(p)))
		}
	}
	routers := map[int]*os.File{}
	for i := 1; i <= 3; i++ {
		a := netlink.NewLinkAttrs()
		a.Name = fmt.Sprint("veth-v", i)
		must(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: a, PeerName: fmt.Sprint("port-v", i)}))
		port, err := netlink.LinkByName(fmt.Sprint("port-v", i))
		must(t, err)
		must(t, netlink.LinkSetMaster(port, bridge))
		must(t, k.SetUp(fmt.Sprint("port-v", i), true))
		cable, err := netlink.LinkByName(a.Name)
		must(t, err)
		must(t, unix.Unshare(unix.CLONE_NEWNET))
		routers[i] = namespace(t)
		enter(t, home)
		must(t, netlink.LinkSetNsFd(cable, int(routers[i].Fd())))
		enter(t, routers[i])
		must(t, k.CreateInstance("out"))
		must(t, k.CreateInstance("in")) // for the traffic inside
		address(a.Name, "out", fmt.Sprintf("10.90.0.%d/24", i), fmt.Sprintf("2001:db8:90::%d/64", i))
		enter(t, home)
	}
	// reach sends from the first router to another one.
	reach := func(to string, router, size int) error {
		enter(t, routers[router])
		server, err := serveEcho("vrf-in", to)
		enter(t, routers[1])
		if err != nil {
			return err
		}
		defer func() { _ = server.Close() }()
		return ask("vrf-in", to, size)
	}
	reaches := func(what, to string, router, size int) {
		t.Helper()
		if err := reach(to, router, size); err != nil {
			t.Errorf("%s: %s with %d bytes: %v", what, to, size, err)
		}
	}
	for n, outside := range []string{"10.90.0.", "2001:db8:90::"} {
		end := func(i int) netip.Addr { return netip.MustParseAddr(fmt.Sprint(outside, i)) }
		for i := 1; i <= 3; i++ {
			enter(t, routers[i])
			name, s := "vxlan81", VXLANSegment{VNI: 1<<24 - 1, Local: end(i), Port: 4789, Instance: "out"}
			if i == 3 { // as others configure it on Linux
				out, err := exec.Command("ip", "link", "add", name, "type", "vxlan", "id", fmt.Sprint(s.VNI), "dstport", "4789", "local", s.Local.String(), "remote", end(1).String(), "dev", "vrf-out").CombinedOutput()
				if err != nil {
					t.Fatalf("%s: %v", out, err)
				}
				must(t, k.SetMTU(name, 1430))
				must(t, k.CreateVLAN(name+".5", VLANTag{Parent: name, ID: 5, Protocol: Dot1Q}))
				address(name, "in", fmt.Sprintf("10.91.%d.3/24", n))
				address(name+".5", "in", fmt.Sprintf("10.92.%d.3/24", n))
				continue
			}
			must(t, k.CreateVXLAN(name, s))
			remotes := []netip.Addr{end(i%3 + 1), end((i+1)%3 + 1)}
			if i == 1 {
				remotes = remotes[:1] // the second one comes later
			}
			for range 2 {
				must(t, k.SetRemotes(name, remotes))
			}
			must(t, k.SetMAC(name, s.MAC()))
			if l := link(t, k, name); l == nil || l.Kind != VXLAN || *l.VXLAN != s || !slices.Equal(l.Remotes, remotes) || l.MAC != s.MAC() {
				t.Errorf("read back %+v", l)
			}
			must(t, k.SetMTU(name, 1430))
			must(t, k.CreateVLAN(name+".5", VLANTag{Parent: name, ID: 5, Protocol: Dot1Q}))
			address(name, "in", fmt.Sprintf("10.91.%d.%d/24", n, i), fmt.Sprintf("2001:db8:91%d::%d/64", n, i))
			address(name+".5", "in", fmt.Sprintf("10.92.%d.%d/24", n, i))
		}
		enter(t, routers[1])
		reaches("first end", fmt.Sprintf("10.91.%d.2", n), 2, 1400)
		reaches("first end", fmt.Sprintf("2001:db8:91%d::2", n), 2, 1380)
		if err := reach(fmt.Sprintf("10.91.%d.3", n), 3, 100); err == nil {
			t.Error("reached an end that is not configured")
		}
		all := []netip.Addr{end(2), end(3)}
		must(t, k.SetRemotes("vxlan81", all))
		reaches("second end", fmt.Sprintf("10.91.%d.3", n), 3, 1400)
		reaches("VLAN", fmt.Sprintf("10.92.%d.3", n), 3, 1300)
		macs, err := k.MACs()
		must(t, err)
		if !slices.ContainsFunc(macs, func(m LearnedMAC) bool { return m.Interface == "vxlan81" && m.Remote == end(3) }) {
			t.Errorf("learned %v", macs)
		}
		hosts, err := k.Neighbors()
		must(t, err)
		for _, h := range hosts {
			if h.Interface == "vxlan81" && (h.Address == end(2) || h.Address == end(3)) {
				t.Errorf("a remote end is not a host in the network: %+v", h)
			}
		}
		if n := learnedFrom(t, "vxlan81", end(2)); n == 0 {
			t.Error("what was learned from the first end is gone")
		}
		must(t, k.SetMTU("vxlan81", 1500))
		enter(t, routers[2])
		must(t, k.SetMTU("vxlan81", 1500))
		enter(t, routers[1])
		reaches("large", fmt.Sprintf("10.91.%d.2", n), 2, 1450) // travels in two parts

		must(t, k.SetRemotes("vxlan81", all[:1]))
		if n := learnedFrom(t, "vxlan81", end(3)); n != 0 {
			t.Errorf("%d addresses of an end that is gone", n)
		}
		for i := 1; i <= 3; i++ {
			enter(t, routers[i])
			must(t, k.Delete("vxlan81"))
		}
	}
	if err := k.CreateVXLAN("vxlan81", VXLANSegment{VNI: 1, Local: netip.MustParseAddr("10.90.0.1"), Port: 4789, Instance: "none"}); err == nil {
		t.Error("created an interface in a missing instance")
	}
}

func namespace(t *testing.T) *os.File {
	t.Helper()
	f, err := os.Open("/proc/thread-self/ns/net")
	must(t, err)
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func enter(t *testing.T, f *os.File) {
	t.Helper()
	must(t, unix.Setns(int(f.Fd()), unix.CLONE_NEWNET))
}

// learnedFrom counts the addresses behind a remote end.
func learnedFrom(t *testing.T, name string, end netip.Addr) (n int) {
	t.Helper()
	l, err := netlink.LinkByName(name)
	must(t, err)
	entries, err := netlink.NeighList(l.Attrs().Index, unix.AF_BRIDGE)
	must(t, err)
	for _, e := range entries {
		if a, ok := netip.AddrFromSlice(e.IP); ok && a.Unmap() == end && e.HardwareAddr.String() != everywhere.String() {
			n++
		}
	}
	return n
}

// TestVXLANPorts: what the validation refuses is what the kernel refuses.
func TestVXLANPorts(t *testing.T) {
	k := requireNamespace(t)
	if _, err := os.Stat("/sys/module/vxlan"); err != nil {
		t.Skip("the module for VXLAN is not loaded")
	}
	for _, i := range []string{"red", "blue"} {
		must(t, k.CreateInstance(i))
		defer func() { _ = k.Delete("vrf-" + i) }()
	}
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	for name, x := range map[string]struct {
		a, b VXLANSegment
		ok   bool
	}{
		"default and red": {VXLANSegment{VNI: 1, Local: v4, Port: 4789}, VXLANSegment{VNI: 2, Local: v4, Port: 4789, Instance: "red"}, false},
		"red and blue":    {VXLANSegment{VNI: 1, Local: v6, Port: 4789, Instance: "blue"}, VXLANSegment{VNI: 2, Local: v6, Port: 4789, Instance: "red"}, true},
		"IPv4 and IPv6":   {VXLANSegment{VNI: 1, Local: v4, Port: 4789}, VXLANSegment{VNI: 2, Local: v6, Port: 4789, Instance: "red"}, true},
	} {
		must(t, k.CreateVXLAN("vxlan81", x.a))
		must(t, k.CreateVXLAN("vxlan82", x.b))
		must(t, k.SetUp("vxlan81", true))
		if err := k.SetUp("vxlan82", true); (err == nil) != x.ok {
			t.Errorf("%s: %v", name, err)
		}
		must(t, k.Delete("vxlan81"))
		must(t, k.Delete("vxlan82"))
	}
}
