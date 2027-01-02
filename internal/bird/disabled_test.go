package bird

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestDisabled: what somebody switched off is told from what BIRD stopped because of too many
// routes, whatever was before.
func TestDisabled(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	conf := func(option string) string {
		return fmt.Sprintf(`router id 1.1.1.1; protocol device {} protocol bgp a { %s local 127.0.0.1 port 17903 as 65001; neighbor 127.0.0.2 port 17904 as 65002;
  multihop; connect delay time 1; connect retry time 1; error wait time 1, 1; ipv4 { import limit 2 action disable; import all; export none; }; }`, option)
	}
	neighbor := func(routes string) string {
		return `router id 2.2.2.2; protocol device {} protocol static { ipv4; ` + routes + ` } protocol bgp b { local 127.0.0.2 port 17904 as 65002; neighbor 127.0.0.1 port 17903 as 65001;
  multihop; connect delay time 1; connect retry time 1; error wait time 1, 1; ipv4 { import all; export all; }; }`
	}
	d, other := start(t, conf("")), start(t, neighbor("route 10.0.0.0/16 blackhole;"))
	wait := func(what, state string, disabled bool) *Session {
		t.Helper()
		var l []*Session
		for range 150 {
			l, _ = d.Sessions(t.Context())
			if len(l) == 1 && l[0].State == state && l[0].Disabled == disabled {
				return l[0]
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("%s: not %s, disabled %v: %+v", what, state, disabled, l)
		return nil
	}
	set := func(d Daemon, conf string) {
		t.Helper()
		if err := d.Configure(t.Context(), conf); err != nil {
			t.Fatal(err)
		}
	}
	wait("first", "Established", false)
	set(d, conf("disabled;"))
	wait("switched off", "Down", true)
	set(d, conf(""))
	wait("again", "Established", false)
	if err := d.Shutdown(t.Context(), func(*Session) bool { return true }, "new fans"); err != nil {
		t.Fatal(err)
	}
	wait("maintenance", "Down", true)
	set(d, conf(""))
	wait("after maintenance", "Established", false)
	set(other, neighbor("route 10.0.0.0/16 blackhole; route 10.1.0.0/16 blackhole; route 10.2.0.0/16 blackhole;"))
	if s := wait("too many routes", "Down", false); !strings.Contains(s.LastError, "limit") {
		t.Errorf("error %q", s.LastError)
	}
	set(d, conf("disabled;"))
	wait("switched off after an error", "Down", true)
}
