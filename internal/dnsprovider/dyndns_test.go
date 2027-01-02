package dnsprovider_test

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/dnsprovider"
	"github.com/routedbits/axion/internal/dyndns"
	"github.com/routedbits/axion/internal/netif"
)

// TestDynamicDNS keeps a name up to date on a real server.
func TestDynamicDNS(t *testing.T) {
	const name = "edge1.example.net"
	u := dnsprovider.At(dnsprovider.Knot(t), "hmac-sha256")
	var address atomic.Value
	address.Store("192.0.2.1")
	m := &dyndns.Manager{
		Log: slog.New(slog.NewTextHandler(t.Output(), nil)),
		Addresses: func(string) ([]netif.Lasting, error) {
			return []netif.Lasting{{Addr: netip.MustParseAddr(address.Load().(string)), Static: true}}, nil
		},
		Watch:   func(ctx context.Context, _ func()) error { <-ctx.Done(); return nil },
		Records: func(dnsprovider.Access) dnsprovider.Records { return u },
	}
	go m.Run(t.Context())
	zone := dnsprovider.Zone{ID: "example.net"}
	list := func() string {
		l, err := u.List(t.Context(), zone, name)
		if err != nil {
			return err.Error()
		}
		var out []string
		for _, r := range l {
			out = append(out, fmt.Sprintf("%s %d %s", r.Content, r.TTL, r.Comment))
		}
		slices.Sort(out)
		return strings.Join(out, ", ")
	}
	wait := func(want, failure string) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			s, got := m.Status()[0], list()
			if got == want && (s.Error == "") == (failure == "") && strings.Contains(s.Error, failure) {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("records %q, want %q; status %+v", got, want, s)
			}
		}
	}
	update := func(adopt bool) {
		t.Helper()
		if err := m.Update(name, adopt); err != nil {
			t.Fatal(err)
		}
	}
	n := dyndns.Name{Name: name, Interface: "eth0", IPv4: true, TTL: 60, Owner: "r1"}
	for end := time.Now().Add(10 * time.Second); strings.Contains(list(), "DNS server"); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal(list())
		}
	}
	m.Configure([]dyndns.Name{n})
	wait("192.0.2.1 60 axion r1", "")
	n.TTL = 120
	m.Configure([]dyndns.Name{n})
	wait("192.0.2.1 120 axion r1", "")
	address.Store("192.0.2.2")
	update(false)
	wait("192.0.2.2 120 axion r1", "")

	// Somebody adds an address to ours.
	by := func(what string) {
		t.Helper()
		if err := dnsprovider.Nsupdate(t, u, what); err != nil {
			t.Fatal(err)
		}
	}
	by("add " + name + " 120 A 198.51.100.7")
	update(false)
	wait("192.0.2.2 120 axion r1, 198.51.100.7 120 ", "198.51.100.7 is not from this router")
	// And replaces ours.
	by("del " + name + " A 192.0.2.2")
	update(false)
	wait("198.51.100.7 120 ", "198.51.100.7 is not from this router")
	update(true)
	wait("192.0.2.2 120 axion r1", "")
	if got := dnsprovider.Texts(t, u, name); got != "axion r1 A 192.0.2.2" {
		t.Errorf("texts %q", got)
	}
}
