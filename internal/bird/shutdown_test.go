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

// TestShutdown: a neighbor hears why its session ends, also one from a range, and it comes back
// with a configuration that lets it.
func TestShutdown(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	name := RangeName("", netip.MustParsePrefix("127.0.0.0/8"))
	conf := `router id 1.1.1.1; protocol device {} protocol bgp ` + name + ` { %s local 127.0.0.1 port 17903 as 65001;
  neighbor range 127.0.0.0/8 external; multihop; dynamic name "` + name + `_"; ipv4 { import all; export all; }; }`
	d := start(t, fmt.Sprintf(conf, ""))
	other := start(t, `router id 2.2.2.2; protocol device {}
protocol bgp b { local 127.0.0.2 port 17904 as 65002; neighbor 127.0.0.1 port 17903 as 65001; multihop; connect delay time 1; connect retry time 1; error wait time 1, 1; ipv4 { import all; export all; }; }`)
	ctx := t.Context()
	of := func(neighbor string) func(*Session) bool {
		return func(s *Session) bool { return s.Of("", neighbor) }
	}
	wait := func(up bool) *Session {
		t.Helper()
		var l []*Session
		for range 150 {
			l, _ = other.Sessions(ctx)
			if len(l) == 1 && l[0].Up() == up {
				return l[0]
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("up is not %v: %+v", up, l)
		return nil
	}
	if s := wait(true); !s.Resends() || !s.Of("", "127.0.0.1") || !s.Of("", "") || s.Of("", "127.0.0.2") || s.Of("red", "127.0.0.1") || s.Of("", "127.0.0.0/8") {
		t.Errorf("session %+v", s)
	}
	if err := d.Shutdown(ctx, of("127.0.0.9"), "not you"); err != nil {
		t.Error(err)
	}
	if err := d.Shutdown(ctx, of("127.0.0.0/8"), `new fans, 50% \ done`); err != nil {
		t.Error(err)
	}
	if err := d.Configure(ctx, fmt.Sprintf(conf, "disabled;")); err != nil {
		t.Error(err)
	}
	if s := wait(false); !strings.Contains(strings.Join(s.Other, "\n"), `new fans, 50% \ done`) {
		t.Errorf("the neighbor does not know why: %+v", s)
	}
	time.Sleep(3 * time.Second) // longer than it waits before it tries again
	wait(false)
	if err := d.Configure(ctx, fmt.Sprintf(conf, "")); err != nil {
		t.Error(err)
	}
	wait(true)
	// A restart of the machine has failed: the configuration never kept the session down.
	if err := d.Shutdown(ctx, of(""), "restart"); err != nil {
		t.Error(err)
	}
	wait(false)
	if err := d.Configure(ctx, fmt.Sprintf(conf, "")); err != nil {
		t.Error(err)
	}
	wait(true)
	for _, text := range []string{`"; down`, "a\nb", strings.Repeat("a", 129), "ü"} {
		if err := d.Shutdown(ctx, of(""), text); !errors.Is(err, ErrQuery) {
			t.Errorf("%q: %v", text, err)
		}
	}
}

// TestRangeStartsAgain: BIRD closes the listening socket of a range and opens it again at once.
func TestRangeStartsAgain(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	conf := func(option string) string {
		return fmt.Sprintf(`router id 1.1.1.1; protocol device {} protocol bgp a { %s local 127.0.0.1 port 17903 as 65001;
  neighbor range 127.0.0.0/8 external; multihop; dynamic name "a_"; ipv4 { import all; export none; }; }`, option)
	}
	d := start(t, conf(""))
	start(t, `router id 2.2.2.2; protocol device {}
protocol bgp b { local 127.0.0.2 port 17904 as 65002; neighbor 127.0.0.1 port 17903 as 65001; multihop; connect delay time 1; connect retry time 1; error wait time 1, 1; ipv4 { import all; export all; }; }`)
	for i := range 8 {
		// A session keeps the socket open while the range is disabled.
		up := func(s *Session) bool { return s.Up() }
		for range 100 {
			if l, _ := d.Sessions(t.Context()); slices.ContainsFunc(l, up) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		for _, option := range []string{"disabled;", ""} {
			if err := d.Configure(t.Context(), conf(option)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(200 * time.Millisecond)
		}
		l, err := d.Sessions(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range l {
			if s.LastError != "" {
				t.Fatalf("start %d: %+v", i, s)
			}
		}
	}
}
