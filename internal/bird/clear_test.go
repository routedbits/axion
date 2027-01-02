package bird

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// answer serves every command on a socket with what f writes.
func answer(t *testing.T, f func(cmd string, c io.Writer)) string {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "ctl")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = io.WriteString(c, hello)
				for r := bufio.NewScanner(c); r.Scan(); {
					f(r.Text(), c)
				}
			}()
		}
	}()
	return socket
}

// TestClearWhileBusy: what BIRD shows while it applies a commit, or closes a session, is not yet the truth.
func TestClearWhileBusy(t *testing.T) {
	const name = "bgp_192_0_2_1"
	show := func(state, lastError string) string {
		return "1002-" + name + " BGP --- start x\n1006-  BGP state: " + state + "\n" + lastError + "0000 \n"
	}
	const limit = "1006-  Last error: Automatic shutdown: Route limit exceeded\n"
	for _, tt := range []struct {
		name, before, after, want string
		busy                      int // how often BIRD says so
	}{
		{"commit disables it", show("Down", limit), show("Down", ""), "is disabled", 3},
		{"still closing", "", show("Close", ""), "is disabled", 0},
		{"commit never ends", show("Down", limit), "", "still busy with the previous configuration", 1 << 30},
	} {
		t.Run(tt.name, func(t *testing.T) {
			asked, enabled := 0, make(chan string, 10)
			d := Daemon{Socket: answer(t, func(cmd string, c io.Writer) {
				reply := "0000 \n"
				switch {
				case strings.HasPrefix(cmd, "restart"):
					reply = "0008-" + name + ": already disabled\n0000 \n"
				case cmd == "configure status" && asked < tt.busy:
					asked++
					reply = "0004-Reconfiguration in progress\n0000 \n"
				case cmd == "show protocols all" && asked < tt.busy:
					reply = tt.before
				case cmd == "show protocols all":
					reply = tt.after
				case strings.HasPrefix(cmd, "enable"):
					enabled <- cmd
				}
				_, _ = io.WriteString(c, reply)
			})}
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			if err := d.Clear(ctx, "", "192.0.2.1", false); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("%v, want %q", err, tt.want)
			}
			if len(enabled) > 0 {
				t.Errorf("sent %q", <-enabled)
			}
		})
	}
}

// TestClearDuringCommit: a commit disables a session just when it is started again, with a real BIRD.
func TestClearDuringCommit(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	conf := func(option string) string {
		return fmt.Sprintf(`router id 1.1.1.1; protocol device {} protocol bgp bgp_127_0_0_2 { %s local 127.0.0.1 port 17903 as 65001; neighbor 127.0.0.2 port 17904 as 65002;
  multihop; connect delay time 1; connect retry time 1; error wait time 1, 1; ipv4 { import limit 1 action disable; import all; export none; }; }`, option)
	}
	d := start(t, conf(""))
	start(t, `router id 2.2.2.2; protocol device {} protocol static { ipv4; route 10.0.0.0/16 blackhole; route 10.1.0.0/16 blackhole; }
protocol bgp b { local 127.0.0.2 port 17904 as 65002; neighbor 127.0.0.1 port 17903 as 65001; multihop; connect delay time 1; connect retry time 1; error wait time 1, 1; ipv4 { import all; export all; }; }`)
	until := func(what string, is func(*Session) bool) {
		t.Helper()
		var l []*Session
		for range 150 {
			if l, _ = d.Sessions(t.Context()); slices.ContainsFunc(l, is) {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("not %s: %+v", what, l)
	}
	until("stopped", func(s *Session) bool { return s.State == "Down" && s.LastError != "" })

	committed := make(chan error, 1)
	between := d
	between.Socket = answer(t, func(cmd string, c io.Writer) {
		if strings.HasPrefix(cmd, "enable") {
			done := make(chan struct{})
			go func() {
				committed <- d.Configure(context.WithoutCancel(t.Context()), conf("disabled;"))
				close(done)
			}()
			select { // it has to wait
			case <-done:
			case <-time.After(300 * time.Millisecond):
			}
		}
		var refused *Error
		err := d.command(context.WithoutCancel(t.Context()), cmd, func(l line) bool {
			_, _ = fmt.Fprintf(c, "%04d-%s\n", l.code, l.text)
			return true
		})
		if errors.As(err, &refused) {
			_, _ = fmt.Fprintf(c, "%04d %s\n", refused.Code, refused.Text)
			return
		}
		_, _ = io.WriteString(c, "0000 \n")
	})
	if err := between.Clear(t.Context(), "", "127.0.0.2", false); err != nil {
		t.Errorf("clear: %v", err)
	}
	if err := <-committed; err != nil {
		t.Fatal(err)
	}
	until("disabled", func(s *Session) bool { return s.Disabled })
}
