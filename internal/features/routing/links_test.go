package routing

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/netif"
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

// TestInterfaceReplaced: an interface is removed and comes back at once, such as a tunnel, while
// a neighbor behind it sends routes. The old connection is of no use then, and nobody would notice
// before the hold time ends.
func TestInterfaceReplaced(t *testing.T) {
	cables(t)
	const near, far = "fe80::1", "fe80::2"
	replaced := func() net.Listener {
		t.Helper()
		if err := (netif.Kernel{}).Delete("eth91"); err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth91"}, PeerName: "eth91far"}); err != nil {
			t.Fatal(err)
		}
		for name, address := range map[string]string{"eth91far": far, "eth91": near} {
			link, err := netlink.LinkByName(name)
			if err != nil {
				t.Fatal(err)
			}
			a, _ := netlink.ParseAddr(address + "/64")
			a.Flags = unix.IFA_F_NODAD // ready at once
			if err := errors.Join(netlink.LinkSetUp(link), netlink.AddrReplace(link, a)); err != nil {
				t.Fatal(err)
			}
		}
		link, err := netlink.LinkByName("eth91far")
		if err != nil {
			t.Fatal(err)
		}
		// Go remembers names of interfaces for a while, so this takes the number.
		l, err := net.Listen("tcp", fmt.Sprintf("[%s%%%d]:17935", far, link.Attrs().Index))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	serve := func(l net.Listener) {
		go feed.Table{AS: 65010, IPv4: 3000000, Paths: 3000000, Seed: 1, Router: [4]byte{10, 77, 2, 2}}.Serve(l)
	}
	l := replaced()
	serve(l)
	d := run(t, strings.NewReplacer("neighbor "+far, "connect delay time 1; connect retry time 1; error wait time 1, 1; neighbor "+far, "import filter {", "import filter { reject; ").Replace(Render(parse(t, `policy-options { policy-statement ALL { term all { then accept; } } }
interfaces { eth91 { family inet6; } }
routing-options { router-id 192.0.2.1; autonomous-system 65000; }
protocols { bgp { group g { type external; import ALL; neighbor `+far+`%eth91 { peer-as 65010; port 17935; } } } }`))))
	established := func(old string) string {
		t.Helper()
		var s []*bird.Session
		for range 400 {
			s, _ = d.Sessions(t.Context())
			if len(s) == 1 && s[0].State == "Established" && s[0].Since != old {
				return s[0].Since
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("no new session: %+v", s[0])
		return old
	}
	signal := func(s unix.Signal) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(filepath.Dir(d.Socket), "pid"))
		if err != nil {
			t.Fatal(err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err := errors.Join(err, unix.Kill(pid, s)); err != nil {
			t.Fatal(err)
		}
	}
	since := established("")
	for range 5 {
		time.Sleep(1100 * time.Millisecond) // the time of a session has no fractions
		_ = l.Close()
		signal(unix.SIGSTOP) // as if it was busy, so that it sees the end only
		l = replaced()
		signal(unix.SIGCONT)
		serve(l)
		since = established(since)
	}
}
