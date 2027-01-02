package bird

import (
	"fmt"
	"os/exec"
	"testing"
	"time"
)

// TestActiveRoutes: the best route moves to another neighbor as the next hop of the first is
// lost, and the numbers of active routes with it.
func TestActiveRoutes(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	conf := func(hops string) string {
		return `router id 1.1.1.1; protocol device {} protocol static { ipv4; ` + hops + ` }
template bgp T { local 127.0.0.1 port 17903 as 65001; multihop; ipv4 { import all; export none; }; }
protocol bgp a from T { neighbor 127.0.0.2 port 17904 as 65001; }
protocol bgp b from T { neighbor 127.0.0.3 port 17904 as 65001; }`
	}
	neighbor := func(i int, routes string) string {
		return fmt.Sprintf(`router id 1.1.1.%d; protocol device {} protocol static { ipv4; %s }
protocol bgp r { local 127.0.0.%[1]d port 17904 as 65001; neighbor 127.0.0.1 port 17903 as 65001; multihop; strict bind; connect delay time 1; connect retry time 1; error wait time 1, 1;
  ipv4 { import none; export filter { bgp_next_hop = 192.0.2.%[1]d; accept; }; }; }`, i, routes)
	}
	const route, hopA, hopB = "route 198.51.100.0/24 blackhole;", `route 192.0.2.2/32 via "lo";`, `route 192.0.2.3/32 via "lo";`
	d := start(t, conf(hopA+hopB))
	start(t, neighbor(2, route))
	b := start(t, neighbor(3, route))

	expect := func(when, want string) {
		t.Helper()
		got := ""
		for range 150 {
			got = ""
			l, err := d.Sessions(t.Context())
			if err != nil {
				got = err.Error()
			}
			for _, s := range l {
				for _, f := range s.Families {
					got += fmt.Sprintf("%s %d of %d, ", s.Neighbor, f.Active, f.Imported)
				}
			}
			if got == want {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("%s: %s\nwant %s", when, got, want)
	}
	expect("both announce it", "127.0.0.2 1 of 1, 127.0.0.3 0 of 1, ")
	if err := d.Configure(t.Context(), conf(hopB)); err != nil {
		t.Fatal(err)
	}
	expect("without the next hop of the first", "127.0.0.2 0 of 1, 127.0.0.3 1 of 1, ")
	if err := b.Configure(t.Context(), neighbor(3, "")); err != nil {
		t.Fatal(err)
	}
	expect("the second withdraws it", "127.0.0.2 1 of 1, 127.0.0.3 0 of 0, ")
}
