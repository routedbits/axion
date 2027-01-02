package qos

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/dhcp"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/testutil"
)

func parse(t *testing.T, text string) *config.Node {
	t.Helper()
	return testutil.Config(t, slices.Concat((&Feature{}).Schema(), interfaces.Feature{}.Schema()), text)
}

func TestValidate(t *testing.T) {
	validate := func(text string) []error { return (&Feature{}).Validate(parse(t, text)) }
	testutil.WantErrors(t, validate(`interfaces { eth0 { shaping-rate 10m; unit 5 { vlan-id 5; shaping-rate 5m; } } }
class-of-service { interface eth0 { class voice { dscp [ ef cs5 ]; guaranteed-rate 1m; maximum-rate 2m; priority high; } class rest { priority low; } }
  interface eth0.5 { class voice { dscp ef; } class other { guaranteed-rate 4m; } } }`))
	testutil.WantErrors(t, validate(`interfaces { eth0 { shaping-rate 10m; } eth1; eth3 { shaping-rate 10m; } }
class-of-service { interface eth1 { class a; } interface eth2 { class a; } interface eth3; interface eth0 {
  class a { dscp ef; guaranteed-rate 5m; maximum-rate 4m; } class b { dscp ef; guaranteed-rate 4m; maximum-rate 11m; }
  class control { dscp af41; } class other { dscp af42; } class c; class d; } }`),
		"eth1: needs a shaping-rate", "eth2: the interface is not configured", "eth3: needs at least one class", "class a: the maximum-rate is below",
		"dscp ef is in class a and class b", "class b: the maximum-rate is above", "class control: this name is reserved", "class other is for everything else", "class c and class d have no dscp", "more than 85 %")
	testutil.WantErrors(t, validate(`interfaces { eth0 { shaping-rate 64k; } } class-of-service { interface eth0 { class a { dscp ef; } class b { dscp af41; }
  class c { dscp af42; } class d { dscp af43; } class e { dscp af31; } class f { dscp af32; } class g { dscp af33; } } }`), "the shaping-rate is too low")
}

// TestShare fills a line and looks at who gets what.
func TestShare(t *testing.T) {
	testutil.RequireNamespace(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := netif.Kernel{}
	check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth68"}, PeerName: "eth69"}))
	t.Cleanup(func() { _ = k.Delete("eth68") })
	check(k.SetUp("eth69", true))
	check(k.SetUp("eth68", true))
	check(k.CreateVLAN("eth68.5", netif.VLANTag{Parent: "eth68", ID: 5, Protocol: netif.Dot1Q}))
	check(k.SetUp("eth68.5", true))
	check(k.AddAddress("eth68", netip.MustParsePrefix("10.9.68.1/24")))
	v6, err := netlink.LinkByName("eth68.5") // through the card, too
	check(err)
	check(netlink.AddrAdd(v6, &netlink.Addr{IPNet: &net.IPNet{IP: net.ParseIP("2001:db8:68::1"), Mask: net.CIDRMask(64, 128)}, Flags: unix.IFA_F_NODAD}))
	for name, a := range map[string]string{"eth68": "10.9.68.2", "eth68.5": "2001:db8:68::2"} {
		l, err := netlink.LinkByName(name)
		check(err)
		check(netlink.NeighAdd(&netlink.Neigh{LinkIndex: l.Attrs().Index, State: netlink.NUD_PERMANENT, IP: net.ParseIP(a), HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 2}}))
	}

	monitor := netif.NewMonitor(k)
	f := New(k, nft.Exec, monitor.NameClasses)
	apply := func(bulk string) {
		t.Helper()
		check(f.Apply(t.Context(), parse(t, `interfaces { eth68 { shaping-rate 10m; } } class-of-service { interface eth68 {
  class gold { dscp af41; guaranteed-rate 5m; } class bulk { dscp cs1; maximum-rate `+bulk+`; priority high; } } }`)))
	}
	t.Cleanup(func() { _ = New(k, nft.Exec, monitor.NameClasses).Apply(context.Background(), parse(t, "")) })
	apply("2m")
	now := func() map[string]netif.ShapingClass {
		t.Helper()
		links, err := monitor.Links()
		check(err)
		out := map[string]netif.ShapingClass{}
		for _, l := range links {
			if l.Name == "eth68" && l.Shaping != nil {
				for _, c := range l.Shaping.Classes {
					out[c.Name] = c
				}
				if l.Shaping.Rate != 10e6 {
					t.Errorf("the rate is %d", l.Shaping.Rate)
				}
			}
		}
		return out
	}
	dial := func(to, port string, dscp int) net.Conn {
		t.Helper()
		c, err := net.Dial("udp", net.JoinHostPort(to, port))
		check(err)
		t.Cleanup(func() { _ = c.Close() })
		raw, err := c.(*net.UDPConn).SyscallConn()
		check(err)
		check(raw.Control(func(fd uintptr) {
			level, option := unix.IPPROTO_IP, unix.IP_TOS
			if strings.Contains(to, ":") {
				level, option = unix.IPPROTO_IPV6, unix.IPV6_TCLASS
			}
			err = unix.SetsockoptInt(int(fd), level, option, dscp<<2)
		}))
		check(err)
		return c
	}
	// fill sends in all classes for a while, and returns how many bits per second of each have
	// left.
	fill := func(dscp ...int) map[string]float64 {
		before := now()
		for { // what waits since the last time would take a part of the line
			time.Sleep(100 * time.Millisecond)
			last := before
			if before = now(); maps.EqualFunc(before, last, func(a, b netif.ShapingClass) bool { return a.Bytes == b.Bytes }) {
				break
			}
		}
		start := time.Now()
		var all sync.WaitGroup
		for _, to := range []string{"10.9.68.2", "2001:db8:68::2"} {
			for _, d := range dscp {
				c := dial(to, "9", d)
				all.Go(func() {
					for time.Since(start) < 2*time.Second {
						_, _ = c.Write(make([]byte, 1200))
					}
				})
			}
		}
		bfd := dial("10.9.68.2", "3784", 48)
		for time.Since(start) < 1800*time.Millisecond {
			_, _ = bfd.Write(make([]byte, 100))
			time.Sleep(20 * time.Millisecond)
		}
		after, took := now(), time.Since(start).Seconds()
		all.Wait()
		out := map[string]float64{}
		for name, c := range after {
			out[name] = float64(c.Bytes-before[name].Bytes) * 8 / took
		}
		if d := after[control].Dropped; d > 0 || after[control].Packets == before[control].Packets {
			t.Errorf("routing protocols: %+v", after[control])
		}
		return out
	}
	// share measures until the line is shared as it should be. The queues are short: on a busy
	// machine, this test may not get the time to keep them full, and others use the gaps.
	share := func(wrong func(got map[string]float64) string, dscp ...int) {
		t.Helper()
		for end := time.Now().Add(2 * time.Minute); ; {
			got := fill(dscp...)
			t.Logf("sent as %v: %v", dscp, got)
			what := wrong(got)
			if what == "" {
				return
			}
			if time.Now().After(end) {
				t.Errorf("%s: %v", what, got)
				return
			}
		}
	}
	near := func(got, want float64) bool { return got > want*0.85 && got < want*1.15 }
	share(func(got map[string]float64) string {
		switch {
		case !near(got["bulk"], 2e6): // although it goes first
			return "not limited to 2 Mbit/s"
		case got[control] > 2e5:
			return "others are in the class of routing protocols"
		case got["gold"] < 4.9e6:
			return "5 Mbit/s are guaranteed"
		case !near(got["gold"]+got["bulk"]+got["other"]+got[control], 10e6):
			return "all together are not 10 Mbit/s"
		case got["other"] < 1e6:
			return "nothing is left for others"
		}
		return ""
	}, 34, 8, 0, 48) // the last one is a mark that anybody can set
	share(func(got map[string]float64) string {
		if !near(got["other"], 10e6) {
			return "nobody else needs the line"
		}
		return ""
	}, 0)

	// A commit that changes a number loses nothing, one without changes does nothing.
	before := now()["other"].Packets
	apply("4m")
	apply("4m")
	if c := now(); c["other"].Packets < before || c["bulk"].Maximum != 4e6 {
		t.Errorf("after a commit: %+v", c)
	}
	// Another daemon does not know what was there.
	f = New(k, nft.Exec, monitor.NameClasses)
	apply("4m")
	if c := now(); c["other"].Packets < before {
		t.Errorf("after a restart: %+v", c)
	}
	check(f.Apply(t.Context(), parse(t, `interfaces { eth68 { shaping-rate 10m; } } class-of-service { interface eth68 { class one { dscp ef; } } }`)))
	if c := now(); len(c) != 3 || c["one"].Guaranteed != 1e5 {
		t.Errorf("other classes: %+v", c)
	}

	// Without classes, the other kind of queue comes back, or none.
	check(f.Apply(t.Context(), parse(t, `interfaces { eth68 { shaping-rate 10m; } }`)))
	if out, err := nft.Exec(t.Context(), "", "list", "tables"); err != nil || strings.Contains(string(out), "axion_qos") {
		t.Errorf("rules are left: %s %v", out, err)
	}
	check(k.SetShaping("eth68", 10e6))
	if c := now(); len(c) != 4 || c["voice"].Name == "" {
		t.Errorf("without classes: %+v", c)
	}
	apply("2m")
	if c := now(); c["gold"].Guaranteed != 5e6 {
		t.Errorf("classes again: %+v", c)
	}
	check(k.SetShaping("eth68", 0))
	if c := now(); len(c) > 0 {
		t.Errorf("still shaped: %+v", c)
	}
}

// only hides the interfaces of other tests, which run at the same time.
type only struct {
	netif.Kernel
	name string
}

func (o only) Links() ([]netif.Link, error) {
	links, err := o.Kernel.Links()
	return slices.DeleteFunc(links, func(l netif.Link) bool { return l.Name != o.name }), err
}

// TestOwner changes between the queues of both packages, as commits and rollbacks do, and
// starts from what a crash leaves.
func TestOwner(t *testing.T) {
	testutil.RequireNamespace(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k := only{name: "eth66"}
	check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth66"}, PeerName: "eth67"}))
	t.Cleanup(func() { _ = k.Delete("eth66") })
	card, err := netlink.LinkByName("eth66")
	check(err)
	index := card.Attrs().Index
	monitor := netif.NewMonitor(netif.Kernel{})
	ifs := interfaces.Feature{Net: k, Shared: map[string]bool{}, SetDHCP: func([]dhcp.Client) error { return nil }}
	f := New(k, nft.Exec, monitor.NameClasses)
	t.Cleanup(func() { _ = f.Apply(context.Background(), parse(t, "")) })
	apply := func(text, want string) {
		t.Helper()
		c := parse(t, text)
		check(f.Check(t.Context(), c))
		check(ifs.Apply(t.Context(), c))
		check(f.Apply(t.Context(), c))
		links, err := monitor.Links()
		check(err)
		var got []string
		for _, l := range links {
			if l.Name == "eth66" && l.Shaping != nil {
				for _, x := range l.Shaping.Classes {
					got = append(got, x.Name)
				}
			}
		}
		slices.Sort(got)
		if strings.Join(got, " ") != want {
			t.Errorf("%s: classes %q", text, got)
		}
	}
	// queues lists the kinds of those in classes.
	queues := func() (kinds []string) {
		t.Helper()
		all, err := netlink.QdiscList(card)
		check(err)
		for _, q := range all {
			if q.Attrs().Parent != netlink.HANDLE_ROOT {
				kinds = append(kinds, q.Type())
			}
		}
		return kinds
	}
	const (
		with    = "interfaces { eth66 { shaping-rate 10m; } } class-of-service { interface eth66 { class gold { dscp ef; } } }"
		without = "interfaces { eth66 { shaping-rate 10m; } }"
		plain   = "background normal video voice"
	)
	apply(with, "control gold other")
	apply(without, plain)
	apply(with, "control gold other")
	apply(strings.Replace(with, "gold", "silver", 1), "control other silver")
	apply(strings.Replace(with, "shaping-rate", "disable; shaping-rate", 1), plain)
	apply(with, "control gold other")
	apply("interfaces { eth66; }", "")

	apply(with, "control gold other")
	check(netlink.QdiscDel(&netlink.GenericQdisc{QdiscAttrs: netlink.QdiscAttrs{LinkIndex: index, Parent: netlink.MakeHandle(1, 0x12)}, QdiscType: "cake"}))
	apply(with, "control gold other")
	if got := queues(); !slices.Equal(got, []string{"cake", "cake", "cake"}) {
		t.Errorf("after a crash: %v", got)
	}
	for _, text := range []string{with, "interfaces { eth66; }"} {
		check(k.SetShaping("eth66", 0))
		check(netlink.QdiscReplace(netlink.NewHtb(netlink.QdiscAttrs{LinkIndex: index, Handle: 1 << 16, Parent: netlink.HANDLE_ROOT})))
		want := ""
		if text == with {
			want = "control gold other"
		}
		apply(text, want)
	}

	// A renamed class on an interface that has lost its queue, as a new one with the same name.
	apply(with, "control gold other")
	check(k.SetShaping("eth66", 0))
	apply(strings.Replace(with, "gold", "silver", 1), "control other silver")

	// Fast lines get the small queue, also if they were slow. The kernel refuses this number.
	apply(with, "control gold other")
	apply(strings.Replace(with, "10m", "34359738368", 1), "control gold other")
	if got := queues(); !slices.Equal(got, []string{"fq_codel", "fq_codel", "fq_codel"}) {
		t.Errorf("a fast line: %v", got)
	}
}

type broken struct{ netif.Kernel }

func (broken) Links() ([]netif.Link, error) { return []netif.Link{{Name: "eth0", Up: true}}, nil }
func (broken) SetClasses(string, uint64, []netif.QueueClass) (int, error) {
	return 0, errors.New("no memory")
}

func TestApplyErrors(t *testing.T) {
	// Without classes, nobody needs a kernel that can do it.
	old := func(_ context.Context, rules string, _ ...string) ([]byte, error) {
		if rules != "" {
			return nil, errors.New("not supported")
		}
		return []byte("table inet axion\n"), nil
	}
	if err := New(broken{}, old, func(map[string][]string) {}).Apply(t.Context(), parse(t, "")); err != nil {
		t.Errorf("without classes: %v", err)
	}
	run := func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("syntax error") }
	err := New(broken{}, run, func(map[string][]string) {}).Apply(t.Context(), parse(t, `interfaces { eth0 { shaping-rate 10m; } eth1 { shaping-rate 1m; } }
class-of-service { interface eth0 { class a; } interface eth1 { class a; } }`))
	if err == nil || !strings.Contains(err.Error(), "interface eth0: no memory") || !strings.Contains(err.Error(), "syntax error") || strings.Contains(err.Error(), "eth1") {
		t.Errorf("%v", err)
	}
}
