package routing

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/routedbits/axion/internal/bird"
)

// TestPlaces: sessions are found in the configuration as BIRD names them, also those of a range.
func TestPlaces(t *testing.T) {
	c := parse(t, `routing-options { router-id 192.0.2.1; autonomous-system 65000; }
interfaces { eth0 { family inet6; } }
protocols { bgp {
  group transit { type external; peer-as 64500; neighbor 192.0.2.2; neighbor fe80::1 { interface eth0; disable; } }
  group peers { type external; peer-as 64501; neighbor 198.51.100.9; listen-range 198.51.100.0/24; }
} }
routing-instances { red { protocols { bgp { group customers { type external; peer-as 64502; neighbor 192.0.2.2; } } } } }`)
	socket := filepath.Join(t.TempDir(), "ctl")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	done := make(chan struct{})
	defer func() { <-done }()
	go func() {
		defer close(done)
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(conn, "0001 BIRD ready.\n")
		_, _ = bufio.NewReader(conn).ReadString('\n')
		session := func(name, address, instance string) {
			_, _ = fmt.Fprintf(conn, "1002-%s BGP --- up now\n1006-%s\n   BGP state: Established\n     Neighbor address: %s\n", name, instance, address)
		}
		inRange := bird.RangeName("", netip.MustParsePrefix("198.51.100.0/24")) + "_1"
		session("a", "192.0.2.2", "")
		session("b", "fe80::1%eth0", "")
		session("c", "198.51.100.9", "")
		session(inRange, "198.51.100.10", "")
		session("d", "192.0.2.2", "  VRF: vrf-red")
		session("e", "203.0.113.1", "")
		_, _ = fmt.Fprint(conn, "0000 \n")
	}()
	sessions, err := bird.Daemon{Socket: socket}.Sessions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Place{{"transit", false}, {"transit", true}, {"peers", false}, {"peers", false}, {"customers", false}, {}}
	if len(sessions) != len(want) {
		t.Fatalf("%d sessions", len(sessions))
	}
	find := Places(c)
	for i, s := range sessions {
		if got := find(s); got != want[i] {
			t.Errorf("%s %s: %+v, want %+v", s.Instance, s.Neighbor, got, want[i])
		}
	}
}
