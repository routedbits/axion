package lldp

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/test/fuzz"
)

func hexed(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const (
	chassis = "0207 04 02005e005301 "
	port    = "0405 05 65746837 " // eth7
	ttl     = "0602 0078 "
	end     = "0000"
)

func TestParse(t *testing.T) {
	f, err := parse(hexed(t, chassis+port+ttl+
		"0a03 737731 "+ // name sw1
		"0c08 4f530a 1b5b33 31 6d "+ // description with a line break and an escape sequence
		"0803 75707e "+
		"100c 05 01 c0000205 02 00000001 00 "+ // management address
		"1018 11 02 20010db8000000000000000000000005 02 00000001 00 "+
		"fe04 00120f01 "+ // of an organization
		end+"ffff"))
	want := Neighbor{Chassis: "02:00:5e:00:53:01", Port: "eth7", System: "sw1", Description: "OS ?[31m", PortDescription: "up~",
		Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.5"), netip.MustParseAddr("2001:db8::5")}}
	if err != nil || fmt.Sprint(f.Neighbor) != fmt.Sprint(want) || f.ttl != 2*time.Minute {
		t.Errorf("%+v, %v, %v", f.Neighbor, f.ttl, err)
	}
	if f, err := parse(hexed(t, chassis+port+ttl)); err != nil || f.Port != "eth7" {
		t.Errorf("without an end: %+v, %v", f, err)
	}
	for name, s := range map[string]string{
		"empty": "", "no port": chassis + ttl + end, "another order": port + chassis + ttl + end, "no TTL": chassis + port + end,
		"cut off": chassis + port + ttl + "0a09 73", "cut off after a type": chassis + port + ttl + "0a", "two names of the chassis": chassis + port + ttl + chassis + end,
		"empty chassis": "0201 04" + port + ttl + end,
	} {
		if f, err := parse(hexed(t, s)); err == nil {
			t.Errorf("%s: %+v", name, f)
		}
	}
}

func TestAnnouncement(t *testing.T) {
	a := announcement{mac: net.HardwareAddr{2, 0, 0x5e, 0, 0x53, 1}, port: "eth7", ttl: hold, name: "r1", system: "axion 1.0", description: strings.Repeat("x", 1000),
		addresses: []netip.Addr{netip.MustParseAddr("192.0.2.5"), netip.MustParseAddr("2001:db8::5")}, index: 7}
	f, err := parse(a.bytes())
	if err != nil || f.Chassis != "02:00:5e:00:53:01" || f.Port != "eth7" || f.System != "r1" || f.Description != "axion 1.0" || f.ttl != hold || !slices.Equal(f.Addresses, a.addresses) || len(f.PortDescription) != maxText {
		t.Errorf("%+v, %v", f, err)
	}
	a.ttl = 0
	if want := hexed(t, chassis+port+"0602 0000"+end); !bytes.Equal(a.bytes(), want) {
		t.Errorf("goodbye % x", a.bytes())
	}
}

func FuzzFrame(f *testing.F) {
	f.Add(hexed(f, chassis+port+ttl+"0a03 737731 100c 05 01 c0000205 02 00000001 00"+end))
	f.Fuzz(func(t *testing.T, b []byte) {
		fuzz.Limit(t)
		got, err := parse(b)
		if err != nil {
			return
		}
		if len(got.Addresses) > maxAddresses {
			t.Error("too many addresses")
		}
		for _, s := range []string{got.Chassis, got.Port, got.System, got.Description, got.PortDescription} {
			if strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) || len([]rune(s)) > maxText {
				t.Errorf("%q", s)
			}
		}
	})
}

func said(id string, ttl time.Duration) frame { return frame{Neighbor{Chassis: id}, id, ttl} }

func TestLimits(t *testing.T) {
	a := New(slog.New(slog.DiscardHandler), "", nil)
	a.Configure(Options{Ports: map[string]Port{"eth1": {}}, Others: &Port{}, Off: []string{"eth2"}})
	now := time.Now()
	for i := range 100 {
		a.hear("eth1", said(fmt.Sprint(i), time.Hour), now)
	}
	a.hear("eth2", said("off", time.Hour), now)
	a.hear("dum0", said("no card", time.Hour), now)
	a.hear("eth3", said("short", time.Second), now.Add(-2*time.Second))
	a.hear("eth4", said("leaves", time.Hour), now)
	a.hear("eth4", said("leaves", 0), now)
	if l := a.Neighbors(); len(l) != maxNeighbors || l[0].Interface != "eth1" {
		t.Errorf("%d: %+v", len(l), l)
	}
	if a.hear("eth1", said("0", time.Hour), now.Add(time.Second)) || !a.Neighbors()[0].Since.Equal(now) {
		t.Error("somebody known counts as new")
	}
	a.Configure(Options{})
	if len(a.heard) != 0 {
		t.Error("it remembers what nobody asks for")
	}
}

func TestFlood(t *testing.T) {
	var l limit
	now := time.Now()
	handled, end := 0, now.Add(10*time.Second)
	for now.Before(end) { // there is always another frame
		handled++
		now = now.Add(time.Microsecond + l.pause(now))
	}
	if handled > 10*maxFrames+1 || handled < 9*maxFrames {
		t.Errorf("%d frames in 10 seconds", handled)
	}
	if (&limit{}).pause(now) != 0 {
		t.Error("a single frame has to wait")
	}
}

// TestCable has two agents at the ends of a cable, of which one only listens at first.
func TestCable(t *testing.T) {
	testutil.RequireNamespace(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	plug := func() {
		t.Helper()
		must(netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth96"}, PeerName: "eth97"}))
		for _, n := range []string{"eth96", "eth97"} {
			l, err := netlink.LinkByName(n)
			must(err)
			must(netlink.LinkSetUp(l))
		}
	}
	unplug := func() {
		if l, err := netlink.LinkByName("eth96"); err == nil {
			_ = netlink.LinkDel(l)
		}
	}
	plug()
	t.Cleanup(unplug)
	start := func() (*Agent, func()) {
		a := New(slog.New(slog.DiscardHandler), "axion 1.0", nil)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { a.Run(ctx); close(done) }()
		return a, func() {
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("it does not end")
			}
		}
	}
	a, stopA := start()
	b, stopB := start()
	defer stopB()
	defer stopA()
	eventually := func(what string, f func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !f(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: %+v, %+v", what, a.Neighbors(), b.Neighbors())
			}
		}
	}
	listen := Options{Ports: map[string]Port{"eth97": {}}}
	speak := Options{Ports: map[string]Port{"eth96": {Send: true, Description: "to b"}}, Hostname: true, Version: true, Addresses: []netip.Addr{netip.MustParseAddr("2001:db8::5")}}
	b.Configure(listen)
	eventually("b does not listen", func() bool { return joined(t, "eth97") && sockets(t) == 1 })
	a.Configure(speak)
	eventually("b hears nothing", func() bool { return len(b.Neighbors()) == 1 })
	host, _ := os.Hostname()
	if n := b.Neighbors()[0]; n.Interface != "eth97" || n.Port != "eth96" || n.System != host || n.Description != "axion 1.0" || n.PortDescription != "to b" || len(n.Addresses) != 1 {
		t.Errorf("%+v", n)
	}
	if l := a.Neighbors(); len(l) != 0 {
		t.Errorf("b says something, but should only listen: %+v", l)
	}
	// b speaks as well, on all cards, and says goodbye when it stops.
	b.Configure(Options{Others: &Port{Send: true}})
	eventually("a hears nothing", func() bool { return len(a.Neighbors()) == 1 })
	if n := a.Neighbors()[0]; n.System != "" || n.Description != "" || n.Port != "eth97" {
		t.Errorf("b tells what it was not asked to: %+v", n)
	}
	b.Configure(Options{})
	eventually("b does not say goodbye", func() bool { return len(a.Neighbors()) == 0 })
	eventually("b still listens", func() bool { return !joined(t, "eth97") && sockets(t) == 1 })

	// Only who is on the cable uses the address of LLDP, and a flood makes nobody deaf
	// on another cable.
	b.Configure(listen)
	eventually("b does not listen again", func() bool { return joined(t, "eth97") && sockets(t) == 2 })
	a.Configure(speak) // says it again
	eventually("b hears nothing any more", func() bool { return len(b.Neighbors()) == 1 })
	out, err := newSender()
	must(err)
	defer out.close()
	l, err := net.InterfaceByName("eth96")
	must(err)
	stranger := announcement{mac: net.HardwareAddr{2, 0, 0, 0, 0, 1}, port: "far away", ttl: hold}.bytes()
	for _, to := range []net.HardwareAddr{{0x33, 0x33, 0, 0, 0, 1}, {1, 0, 0x5e, 0, 0, 1}, {1, 0x80, 0xc2, 0, 0, 0}, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff}} {
		address := &unix.SockaddrLinklayer{Protocol: htons(ethertype), Ifindex: l.Index, Halen: 6}
		copy(address.Addr[:], to)
		must(out.control(func(fd int) error { return unix.Sendto(fd, stranger, 0, address) }))
	}
	must(out.send(l.Index, nil)) // an empty frame does not end it
	neighbor := announcement{mac: net.HardwareAddr{2, 0, 0, 0, 0, 2}, port: "near", ttl: hold}.bytes()
	must(out.send(l.Index, neighbor))
	eventually("the neighbor is missing", func() bool { return len(b.Neighbors()) == 2 })
	if l := b.Neighbors(); l[0].Port != "eth96" || l[1].Port != "near" {
		t.Errorf("heard from far away: %+v", l)
	}

	// The cards are replaced, as when a virtual machine gets others.
	a.Configure(Options{})
	unplug()
	plug()
	b.Configure(listen)
	eventually("neighbors of the old card", func() bool { return len(b.Neighbors()) == 0 && joined(t, "eth97") })
	a.Configure(speak)
	eventually("not after a replacement", func() bool { return len(b.Neighbors()) == 1 })
}

// joined tells whether a card accepts the address of LLDP.
func joined(t *testing.T, name string) bool {
	t.Helper()
	b, err := os.ReadFile("/proc/net/dev_mcast")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) == 5 && f[1] == name && f[4] == "0180c200000e" {
			return true
		}
	}
	return false
}

// sockets counts those that receive LLDP.
func sockets(t *testing.T) (n int) {
	t.Helper()
	b, err := os.ReadFile("/proc/net/packet")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 3 && f[3] == "88cc" {
			n++
		}
	}
	return n
}
