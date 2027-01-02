package routing

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/test/feed"
)

// TestLinksAndUpdates: links go down while a neighbor sends routes through them. What BIRD
// then has are routes through a link, or none if there is no other way.
func TestLinksAndUpdates(t *testing.T) {
	ip := cables(t)
	ip("address add 10.78.0.1/24 dev lo")
	t.Cleanup(func() { ip("address del 10.78.0.1/24 dev lo") })
	for _, x := range []struct {
		name     string
		next     [4]byte
		down, up string
		starts   int // what BIRD does at that moment matters, so once is not enough
		times    int // for each of them
		never    string
	}{
		{"of the neighbor", [4]byte{10, 78, 0, 2}, "address del 10.78.0.1/24 dev lo", "address add 10.78.0.1/24 dev lo", 3, 1, "no interface"},
		{"to next hops", [4]byte{10, 77, 2, 2}, "link set eth91 down", "link set eth91 up", 1, 100, "no interface"},
		{"to another way", [4]byte{10, 77, 2, 2}, "address add 10.77.2.3/29 dev eth90", "address del 10.77.2.3/29 dev eth90", 1, 100, "not directly reachable"},
	} {
		for range x.starts {
			t.Run(x.name, func(t *testing.T) {
				l, err := net.Listen("tcp", "10.78.0.2:17933")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = l.Close() })
				go feed.Table{AS: 65010, IPv4: 3000000, Paths: 3000000, Seed: 1, Router: x.next}.Serve(l)
				log := filepath.Join(t.TempDir(), "log")
				d := run(t, strings.NewReplacer(
					"log syslog all;", `log "`+log+`" all;`,
					"neighbor 10.78.0.2", "connect delay time 1; neighbor 10.78.0.2",
					// The routes themselves would only cost time.
					"import filter {", `import filter { if ifname = "" then print "no interface: ", net; reject; `,
				).Replace(Render(parse(t, `policy-options { policy-statement ALL { term all { then accept; } } }
routing-options { router-id 192.0.2.1; autonomous-system 65000; }
protocols { bgp { group g { type external; import ALL; neighbor 10.78.0.2 { peer-as 65010; port 17933; } } } }`))))
				state := func() string {
					l, err := d.Sessions(t.Context())
					if err != nil || len(l) != 1 {
						return "no answer"
					}
					return l[0].State + l[0].LastError
				}
				eventually(t, "the session", "Established", state)
				for range x.times {
					time.Sleep(5 * time.Millisecond)
					ip(x.down)
					time.Sleep(5 * time.Millisecond)
					ip(x.up)
				}
				for range 20 {
					if state() == "no answer" {
						t.Fatal("BIRD does not answer")
					}
					time.Sleep(10 * time.Millisecond)
				}
				if b, err := os.ReadFile(log); err != nil || strings.Contains(string(b), x.never) {
					t.Fatalf("%s, or no log: %v\n%.300s", x.never, err, b)
				}
			})
		}
	}
}

// TestRoutesAfterLinkFailure: the kernel removes the routes of a link that goes down, or of an
// address that is removed. They are back soon after the link or address is, not only after the
// next regular comparison.
func TestRoutesAfterLinkFailure(t *testing.T) {
	ip := cables(t)
	ip("address add 10.78.0.1/24 dev lo")
	t.Cleanup(func() { ip("address del 10.78.0.1/24 dev lo") })
	link, err := netlink.LinkByName("eth91")
	if err != nil {
		t.Fatal(err)
	}
	set := func(address string) {
		t.Helper()
		a, err := netlink.ParseAddr(address)
		if err != nil {
			t.Fatal(err)
		}
		a.Flags = unix.IFA_F_NODAD // ready at once
		if err := netlink.AddrReplace(link, a); err != nil {
			t.Fatal(err)
		}
	}
	const near4, near6 = "10.77.2.1/24", "2001:db8:77:2::1/64"
	replace := func() {
		t.Helper()
		for _, a := range []string{near4, near6} {
			ip("address del " + a + " dev eth91")
			set(a)
		}
	}
	replace()
	const number = 50
	var v4, v6 strings.Builder
	for i := range number {
		fmt.Fprintf(&v4, "route 198.19.%d.0/24 blackhole; ", i)
		fmt.Fprintf(&v6, "route 2001:db8:19%02x::/48 blackhole; ", i)
	}
	runAll(t, Render(parse(t, `policy-options { policy-statement ALL { term all { then accept; } } }
routing-options { router-id 192.0.2.1; autonomous-system 65000; }
protocols { bgp { group g { type external; import ALL; family inet; family inet6; neighbor 10.78.0.2 { peer-as 65010; port 17934; passive; } } } }`)))
	run(t, fmt.Sprintf(`router id 10.78.0.2; protocol device {} protocol static { ipv4; %s } protocol static { ipv6; %s }
protocol bgp far { local 10.78.0.2 port 17934 as 65010; neighbor 10.78.0.1 as 65000; multihop; connect delay time 1; connect retry time 1; error wait time 1, 1;
  ipv4 { import none; export filter { bgp_next_hop = 10.77.2.2; accept; }; };
  ipv6 { import none; export filter { bgp_next_hop = 2001:db8:77:2::2; accept; }; }; }`, v4.String(), v6.String()))
	installed := func() string {
		count := func(family, prefix string) int {
			out, err := exec.Command("ip", family, "route", "show", "proto", "bird", "dev", "eth91").Output()
			if err != nil {
				t.Fatal(err)
			}
			return strings.Count(string(out), prefix)
		}
		return fmt.Sprintf("%d IPv4, %d IPv6", count("-4", "198.19."), count("-6", "2001:db8:19"))
	}
	complete := func(when string) {
		t.Helper()
		want := fmt.Sprintf("%d IPv4, %[1]d IPv6", number)
		for end := time.Now().Add(20 * time.Second); installed() != want; time.Sleep(100 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: %s in the kernel, want %s", when, installed(), want)
			}
		}
	}
	complete("at first")
	for range 4 { // the routes have to be back after the last time, too
		ip("link set eth91 down")
		ip("link set eth91 up")
		set(near6) // gone with the link
		time.Sleep(time.Second)
	}
	complete("after the link was down")
	replace()
	complete("after the addresses were replaced")
}
