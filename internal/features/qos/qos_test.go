package qos

import (
	"context"
	"errors"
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
  class a { dscp [ ef cs6 ]; guaranteed-rate 5m; maximum-rate 4m; } class b { dscp ef; guaranteed-rate 4m; maximum-rate 11m; }
  class control { dscp af41; } class other { dscp af42; } class c; class d; } }`),
		"eth1: needs a shaping-rate", "eth2: the interface is not configured", "eth3: needs at least one class", "class a: dscp cs6 is for routing protocols", "class a: the maximum-rate is below",
		"dscp ef is in class a and class b", "class b: the maximum-rate is above", "class control: this name is reserved", "class other is for everything else", "class c and class d have no dscp", "more than 85 %")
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
	dial := func(to string, dscp int) net.Conn {
		t.Helper()
		c, err := net.Dial("udp", net.JoinHostPort(to, "9"))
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
		before, start := now(), time.Now()
		var all sync.WaitGroup
		for _, to := range []string{"10.9.68.2", "2001:db8:68::2"} {
			for _, d := range dscp {
				c := dial(to, d)
				all.Go(func() {
					for time.Since(start) < 2*time.Second {
						_, _ = c.Write(make([]byte, 1200))
					}
				})
			}
		}
		bgp := dial("10.9.68.2", 48)
		for time.Since(start) < 1800*time.Millisecond {
			_, _ = bgp.Write(make([]byte, 100))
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
	near := func(what string, got, want float64) {
		t.Helper()
		if got < want*0.85 || got > want*1.15 {
			t.Errorf("%s: %.1f Mbit/s, not %.1f", what, got/1e6, want/1e6)
		}
	}
	got := fill(34, 8, 0)
	t.Logf("a full line: %v", got)
	near("limited", got["bulk"], 2e6) // although it goes first
	if got["gold"] < 4.9e6 {
		t.Errorf("guaranteed 5 Mbit/s, got %.1f", got["gold"]/1e6)
	}
	near("all", got["gold"]+got["bulk"]+got["other"]+got[control], 10e6)
	if got["other"] < 1e6 {
		t.Errorf("nothing is left for others: %v", got)
	}
	got = fill(0)
	near("nobody else needs the line", got["other"], 10e6)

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

type broken struct{ netif.Kernel }

func (broken) Links() ([]netif.Link, error) { return []netif.Link{{Name: "eth0", Up: true}}, nil }
func (broken) SetClasses(string, uint64, []netif.QueueClass) (int, error) {
	return 0, errors.New("no memory")
}

func TestApplyErrors(t *testing.T) {
	run := func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("syntax error") }
	err := New(broken{}, run, func(map[string][]string) {}).Apply(t.Context(), parse(t, `interfaces { eth0 { shaping-rate 10m; } eth1 { shaping-rate 1m; } }
class-of-service { interface eth0 { class a; } interface eth1 { class a; } }`))
	if err == nil || !strings.Contains(err.Error(), "interface eth0: no memory") || !strings.Contains(err.Error(), "syntax error") || strings.Contains(err.Error(), "eth1") {
		t.Errorf("%v", err)
	}
}
