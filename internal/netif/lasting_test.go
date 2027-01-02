package netif

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/testutil"
)

func TestLastingAddresses(t *testing.T) {
	testutil.RequireNamespace(t)
	a := netlink.NewLinkAttrs()
	a.Name = "eth95"
	l := &netlink.Veth{LinkAttrs: a, PeerName: "eth96"}
	if err := netlink.LinkAdd(l); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = netlink.LinkDel(l) }()
	ctx, cancel := context.WithCancel(t.Context())
	changed, ended := make(chan struct{}, 100), make(chan error, 1)
	go func() { ended <- WatchAddresses(ctx, func() { changed <- struct{}{} }) }()
	wait := func(what string) {
		t.Helper()
		select {
		case <-changed:
		case <-time.After(5 * time.Second):
			t.Errorf("%s was not reported", what)
		}
	}
	wait("the beginning")
	for _, x := range []struct {
		address          string
		valid, preferred int // in seconds, 0 is for ever
	}{{"2001:db8::1/64", 1000, 100}, {"2001:db8:1::1/64", 1000, 500}, {"2001:db8:2::1/64", 1000, 0}, {"192.0.2.1/24", 0, 0}, {"192.0.2.2/24", 0, 0}, {"fe80::5/64", 0, 0}} {
		ip, n, err := net.ParseCIDR(x.address)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		if err := netlink.AddrAdd(l, &netlink.Addr{IPNet: n, ValidLft: x.valid, PreferedLft: x.preferred, Flags: unix.IFA_F_NODAD}); err != nil {
			t.Fatal(err)
		}
	}
	wait("an address")
	time.Sleep(300 * time.Millisecond)
	_, n, _ := net.ParseCIDR("2001:db8::/64")
	n.IP = net.ParseIP("2001:db8::1")
	if err := netlink.AddrReplace(l, &netlink.Addr{IPNet: n, ValidLft: 1000, PreferedLft: 50}); err != nil { // renewed
		t.Fatal(err)
	}
	got, err := LastingAddresses("eth95")
	var names []string
	for _, a := range got {
		names = append(names, a.String())
	}
	// 2001:db8:2::1 is valid but not preferred any more.
	if want := "[192.0.2.1 192.0.2.2 2001:db8::1 2001:db8:1::1]"; err != nil || fmt.Sprint(names) != want {
		t.Fatalf("got %v, %v, want %s", got, err, want)
	}
	renewed, other := got[2], got[3]
	const pause = 250 * time.Millisecond // a bit less than above; machines may be slow, so nothing else is certain
	if !got[0].Static || renewed.Static || other.Static || renewed.Age-renewed.Renewed < pause ||
		other.Renewed-renewed.Renewed < pause || other.Age != other.Renewed || other.Age > time.Hour {
		t.Errorf("renewed: %s, %s ago; other: %s, %s ago", renewed.Age, renewed.Renewed, other.Age, other.Renewed)
	}
	if _, err := LastingAddresses("eth97"); err == nil {
		t.Error("an interface that does not exist")
	}
	cancel()
	if err := <-ended; err != nil {
		t.Error(err)
	}
}

func TestSince(t *testing.T) {
	day := uint32(24 * time.Hour / tick)
	for _, x := range []struct {
		now, stamp uint32
		want       time.Duration
	}{{5, 5, 0}, {5, 7, 0}, {400 * day, 10 * day, 390 * 24 * time.Hour}, {3, ^uint32(0), 4 * tick}} {
		if got := since(x.now, x.stamp); got != x.want {
			t.Errorf("since(%d, %d) = %s, want %s", x.now, x.stamp, got, x.want)
		}
	}
}
