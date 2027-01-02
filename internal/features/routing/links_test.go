package routing

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
