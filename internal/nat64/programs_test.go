package nat64_test

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/nat64"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/testutil"
)

// TestPrograms runs the programs between the interfaces as the router does. That would load
// modules into the kernel of the machine, so it only runs if they are there.
func TestPrograms(t *testing.T) {
	testutil.RequireNamespace(t)
	for _, name := range []string{"sch_ingress", "cls_bpf"} {
		if _, err := os.Stat("/sys/module/" + name); err != nil {
			t.Skip("the module " + name + " is not loaded")
		}
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	k, o := netif.Kernel{}, nat64.Options{Prefix: nat64.WellKnown, Clients: 2, Share: 2}
	p := &nat64.Programs{}
	if err := p.Start(o); err == nil {
		t.Error("starts without interfaces")
	}
	if _, err := p.Clients(); err == nil {
		t.Error("has clients although it does not run")
	}
	check(k.SetTranslation(&netif.Translation{Prefix: o.Prefix, MTU: 1500}))
	defer func() { check(k.SetTranslation(nil)) }()
	check(k.Create("dum64", netif.Dummy))
	defer func() { check(k.Delete("dum64")) }()
	check(k.SetUp("dum64", true))
	send := func(from string) {
		t.Helper()
		c, err := net.DialUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(from), 0)), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("[64:ff9b::192.0.2.1]:9")))
		check(err)
		_, err = c.Write([]byte("text"))
		check(errors.Join(err, c.Close()))
	}
	clients := func(p *nat64.Programs, want ...string) map[string]netip.Addr {
		t.Helper()
		l, err := p.Clients()
		check(err)
		got := map[string]netip.Addr{}
		for _, c := range l {
			got[c.Address.String()] = c.Inside
			if !nat64.Inside.Contains(c.Inside) || c.Idle > 60 {
				t.Errorf("%+v", c)
			}
		}
		for _, w := range want {
			if !got[w].IsValid() {
				t.Errorf("%s is missing in %v", w, got)
			}
		}
		if len(got) != len(want) {
			t.Errorf("clients: %v, not %v", got, want)
		}
		return got
	}
	check(p.Start(o))
	for _, a := range []string{"2001:db8:64::1", "2001:db8:64::2", "2001:db8:64::3"} {
		check(k.AddAddress("dum64", netip.MustParsePrefix(a+"/128")))
		send(a)
	}
	first := clients(p, "2001:db8:64::1", "2001:db8:64::2") // and no third one
	check(p.Start(o))
	if again := clients(p, "2001:db8:64::1", "2001:db8:64::2"); again["2001:db8:64::1"] != first["2001:db8:64::1"] {
		t.Errorf("the same options changed something: %v, %v", first, again)
	}
	s, err := p.Forget(nat64.Patience)
	check(err)
	if s.Clients != 2 || s.Limit != 2 || s.Full == 0 {
		t.Errorf("%+v", s)
	}
	if _, err := p.Forget(time.Minute); err == nil {
		t.Error("forgets clients that are in use")
	}

	// Another process continues, if the kernel lets it look: that takes all rights, which the
	// tests only have in a container with --privileged.
	next := &nat64.Programs{}
	check(next.Start(o))
	h, rights := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}, [2]unix.CapUserData{}
	check(unix.Capget(&h, &rights[0]))
	if rights[0].Effective&(1<<unix.CAP_SYS_ADMIN) != 0 {
		if after := clients(next, "2001:db8:64::1", "2001:db8:64::2"); after["2001:db8:64::2"] != first["2001:db8:64::2"] {
			t.Errorf("clients have changed: %v, %v", first, after)
		}
	}

	o.Clients = 3
	check(next.Start(o))
	clients(next)
	send("2001:db8:64::3")
	clients(next, "2001:db8:64::3")
	check(errors.Join(p.Stop(), next.Stop()))
	for _, bad := range []nat64.Options{
		{Prefix: netip.MustParsePrefix("2001:db8::/64"), Clients: 1, Share: 1},
		{Prefix: nat64.WellKnown},
		{Prefix: nat64.WellKnown, Clients: nat64.MaxClients + 1, Share: 1},
		{Prefix: nat64.WellKnown, Clients: 1},
		{Prefix: nat64.WellKnown, Clients: 1, Share: 2},
	} {
		if next.Start(bad) == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}
