package bird

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestClearAfterLimit: a session that a limit has stopped starts again when somebody asks for it, but not
// one that is switched off.
func TestClearAfterLimit(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	const few, many = "route 10.0.0.0/16 blackhole;", "route 10.0.0.0/16 blackhole; route 10.1.0.0/16 blackhole; route 10.2.0.0/16 blackhole;"
	neighbor := func(routes string) string {
		return `router id 2.2.2.2; protocol device {} protocol static { ipv4; ` + routes + ` } protocol bgp b { local 127.0.0.2 port 17904 as 65002; neighbor 127.0.0.1 port 17903 as 65001;
  multihop; connect delay time 1; connect retry time 1; error wait time 1, 1; ipv4 { import all; export where source = RTS_STATIC; }; }`
	}
	const (
		one    = "neighbor 127.0.0.2 port 17904 as 65002; connect delay time 1; connect retry time 1; error wait time 1, 1;"
		ranged = `neighbor range 127.0.0.0/8 external; dynamic name "a_";`
	)
	addr := netip.MustParseAddr("127.0.0.2")
	for _, tt := range []struct{ name, instance, protocol, who, limit string }{
		{"prefix-limit", "", ProtocolName("", addr), one, "import limit 2 action disable"},
		{"receive-limit of a range", "", RangeName("", netip.MustParsePrefix("127.0.0.0/8")), ranged, "receive limit 2 action disable"},
		// Only the name of the protocol tells the instance here: a real one needs an interface.
		{"advertise-limit in an instance", "blue", ProtocolName("blue", addr), one, "export limit 2 action disable"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			conf := func(option string) string {
				return fmt.Sprintf(`router id 1.1.1.1; protocol device {} protocol static { ipv4; route 11.0.0.0/16 blackhole; }
protocol bgp %s { %s local 127.0.0.1 port 17903 as 65001; multihop; %s ipv4 { %s; import all; export all; }; }
protocol static more { disabled; ipv4; route 11.1.0.0/16 blackhole; route 11.2.0.0/16 blackhole; }`, tt.protocol, option, tt.who, tt.limit)
			}
			d, other := start(t, conf("")), start(t, neighbor(few))
			wait := func(what, state, lastError string, not *Session) *Session {
				t.Helper()
				var l []*Session
				for range 150 {
					l, _ = d.Sessions(t.Context())
					for _, s := range l {
						if s.Neighbor == "127.0.0.2" && s.State == state && strings.Contains(s.LastError, lastError) && (not == nil || s.Since != not.Since) {
							return s
						}
					}
					time.Sleep(100 * time.Millisecond)
				}
				t.Fatalf("%s: not %s: %+v", what, state, l)
				return nil
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			refused := func(soft bool, why string) {
				t.Helper()
				if err := d.Clear(t.Context(), tt.instance, "127.0.0.2", soft); !errors.Is(err, ErrQuery) || !strings.Contains(err.Error(), why) {
					t.Errorf("soft %v: %v, want %q", soft, err, why)
				}
			}
			// The side that announces too much, and later less.
			announce := func(routes string) { t.Helper(); must(other.Configure(t.Context(), neighbor(routes))) }
			if strings.HasPrefix(tt.limit, "export") {
				announce = func(routes string) {
					t.Helper()
					must(d.command(t.Context(), map[string]string{few: "disable", many: "enable"}[routes]+" more", func(line) bool { return true }))
				}
			}

			wait("first", "Established", "", nil)
			announce(many)
			stopped := wait("too many", "Down", "limit", nil)
			refused(true, "limit exceeded")
			must(d.Clear(t.Context(), tt.instance, "127.0.0.2", false))
			again := wait("still too many", "Down", "limit", stopped)
			time.Sleep(1500 * time.Millisecond)
			if s := wait("nobody asked", "Down", "limit", nil); s.Since != again.Since {
				t.Errorf("started without being asked: %+v", s)
			}
			announce(few)
			must(d.Clear(t.Context(), tt.instance, "127.0.0.2", false))
			wait("few again", "Established", "", nil)
			if tt.limit != "import limit 2 action disable" { // the rest does not depend on the limit
				return
			}

			announce(many)
			wait("too many once more", "Down", "limit", nil)
			must(d.Configure(t.Context(), conf("disabled;")))
			refused(false, "is disabled")
			refused(true, "is disabled")
			announce(few)
			must(d.Configure(t.Context(), conf("")))
			wait("switched on", "Established", "", nil)
			must(d.Shutdown(t.Context(), func(s *Session) bool { return s.Up() }, "new fans"))
			refused(false, "is disabled")
			time.Sleep(1500 * time.Millisecond)
			if l, err := d.Sessions(t.Context()); err != nil || !slices.ContainsFunc(l, func(s *Session) bool { return s.Disabled }) {
				t.Errorf("no longer switched off: %+v, %v", l, err)
			}
		})
	}
}
