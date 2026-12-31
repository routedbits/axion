package cli

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/client"
)

func TestExclusive(t *testing.T) {
	r := newRig(t)
	var out strings.Builder
	c := *r.Client
	other := &Shell{Client: &c, Out: &out, Confirm: func(string) bool { return true }}
	run := func(line, wantErr string) string {
		t.Helper()
		out.Reset()
		err := other.Run(context.Background(), line)
		if wantErr == "" && err != nil || wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)) {
			t.Errorf("%s: %v, want %q", line, err, wantErr)
		}
		return out.String()
	}
	r.contains(r.run("show system configuration-lock"), "Nobody")
	r.fails("clear system configuration-lock", "nobody has locked")

	r.contains(r.run("configure exclusive"), "Nobody else")
	r.run("set system host-name mine")
	r.contains(run("show system configuration-lock", ""), "root", "console or SSH")
	if s := run("show system configuration-lock | display json", ""); strings.Contains(s, `"id"`) {
		t.Errorf("the secret of the holder: %s", s)
	}
	run("configure exclusive", "locked by root")
	r.contains(run("configure", ""), "has locked the configuration")
	for _, l := range []string{"set system host-name theirs", "delete system", "commit", "rollback 0"} {
		run(l, "locked by root")
	}
	r.contains(run("show", ""), "host-name mine") // looking is fine
	r.run("commit", "exit")
	run("set system host-name theirs", "") // free as soon as the holder has left

	// Somebody clears it.
	r.fails("configure exclusive", "not committed")
	run("rollback 0", "")
	r.run("configure exclusive", "set system host-name unfinished")
	r.contains(run("run clear system configuration-lock", ""), "Cleared")
	r.fails("commit", "exclusive access to the configuration has ended")
	if s := run("show", ""); !strings.Contains(s, "host-name mine") {
		t.Errorf("unfinished changes are still there: %s", s)
	}
	run("commit", "")
	r.run("exit", "configure", "set system host-name again", "commit", "exit")
}

// TestExitDiscard never asks, and leaves alone what only others have changed.
func TestExitDiscard(t *testing.T) {
	for _, configure := range []string{"configure", "configure exclusive"} {
		r := newRig(t)
		r.Confirm = func(q string) bool { t.Errorf("%s: %s", configure, q); return false }
		r.run(configure, "set system host-name unwanted", "edit system", "exit discard | display request")
		r.contains(r.run("show"), "unwanted") // the request was only shown
		if r.contains(r.run("exit discard"), "are discarded"); r.configuring || len(r.path) > 0 {
			t.Errorf("%s: still configuring at %q", configure, r.path)
		}
		r.contains(r.run("show system configuration-lock"), "Nobody")
		if s := r.run("configure", "show"); strings.Contains(s, "unwanted") {
			t.Errorf("%s: kept: %s", configure, s)
		}
		r.run("exit")
	}

	r := newRig(t)
	c := *r.Client
	other := &Shell{Client: &c, Out: io.Discard, Confirm: func(string) bool { return true }}
	run := func(lines ...string) {
		t.Helper()
		for _, l := range lines {
			if err := other.Run(context.Background(), l); err != nil {
				t.Fatalf("%s: %v", l, err)
			}
		}
	}
	kept := func() {
		t.Helper()
		if r.contains(r.run("exit discard"), "They are kept"); r.configuring {
			t.Error("still configuring")
		}
		r.contains(r.run("configure", "show"), "theirs")
	}
	run("configure", "set system host-name theirs")
	r.run("configure")
	kept()
	r.run("set system host-name mine", "rollback 0") // nothing of it is left
	run("set system host-name theirs")
	kept()
	r.run("set system host-name mine")
	run("rollback 0", "exit", "configure exclusive", "set system host-name theirs")
	kept()
	r.fails("exit now", "")
}

// TestLeaveExclusive asks before it discards something.
func TestLeaveExclusive(t *testing.T) {
	r := newRig(t)
	r.run("configure exclusive", "set system host-name unfinished")
	r.answer = false
	r.run("exit")
	r.run("exit | display request") // does nothing
	r.contains(r.run("show"), "unfinished")
	r.contains(r.run("run show system configuration-lock"), "root")
	r.answer = true
	r.run("exit")
	r.contains(r.run("show system configuration-lock"), "Nobody")
	if s := r.run("configure", "show"); strings.Contains(s, "unfinished") {
		t.Errorf("kept: %s", s)
	}
	r.run("exit", "configure exclusive")
	r.answer = false
	r.run("exit") // nothing to ask about
	r.contains(r.run("show system configuration-lock"), "Nobody")

	// The terminal goes away, also while the question waits.
	term := &typist{Reader: strings.NewReader("configure exclusive\rset system host-name x\rexit\r")}
	if err := Interact(context.Background(), r.Client, term, nil); err != nil {
		t.Error(err)
	}
	r.contains(r.run("show system configuration-lock"), "Nobody")
}

// TestLockEndsWithItsHolder: no session can leave a lock behind.
func TestLockEndsWithItsHolder(t *testing.T) {
	r := newRig(t)
	free := func(name string) {
		t.Helper()
		for range 200 {
			if strings.Contains(r.run("show system configuration-lock"), "Nobody") {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Errorf("%s: still locked", name)
	}
	c := *r.Client
	s := &Shell{Client: &c, Out: io.Discard}
	if err := s.Script(context.Background(), strings.NewReader("configure exclusive\nset system host-name x\n")); err != nil {
		t.Fatal(err)
	}
	free("the end of a script")

	// The connection is cut.
	ctx, cancel := context.WithCancel(context.Background())
	c = *r.Client
	got := make(chan bool, 1)
	go func() {
		_ = client.Stream(ctx, &c, "POST", "/v1/config/lock", nil, nil, func(any) error { got <- true; return nil })
	}()
	<-got
	r.contains(r.run("show system configuration-lock"), "root")
	cancel()
	free("a lost connection")
}

func TestRoutesOfNeighbor(t *testing.T) {
	r := newRig(t)
	for line, want := range map[string]string{
		"show bgp neighbor 192.0.2.2 routes":                            " 192.0.2.2 false",
		"show bgp neighbor 192.0.2.2 routes active":                     " 192.0.2.2 true",
		"show route neighbor 192.0.2.2 active":                          " 192.0.2.2 true",
		"show bgp neighbor 192.0.2.2 received-routes 10.0.0.0/8 detail": "received 192.0.2.2 false",
		"show route received neighbor 192.0.2.2":                        "received 192.0.2.2 false",
		"show bgp neighbor 192.0.2.2 advertised-routes | display json":  "advertised 192.0.2.2 false",
	} {
		r.contains(r.run(line), "10.0.0.0/8")
		if q := r.Query; strings.TrimSpace(q.View+" "+q.Neighbor+" "+map[bool]string{true: "true", false: "false"}[q.Active]) != strings.TrimSpace(want) {
			t.Errorf("%s: %+v", line, q)
		}
	}
	if r.run("show bgp neighbor 192.0.2.2 received-routes 10.0.0.1"); r.Query.For != "10.0.0.1" {
		t.Errorf("%+v", r.Query)
	}
	r.fails("show bgp neighbor 192.0.2.2 nonsense", "unexpected argument")
	r.fails("show route received", "neighbor <address>")
}

// TestLeaveSharedCandidate: only who has changed something may lose it.
func TestLeaveSharedCandidate(t *testing.T) {
	r := newRig(t)
	c := *r.Client
	var out strings.Builder
	asked := 0
	other := &Shell{Client: &c, Out: &out, Confirm: func(string) bool { asked++; return true }}
	run := func(lines ...string) {
		t.Helper()
		for _, l := range lines {
			if err := other.Run(context.Background(), l); err != nil {
				t.Errorf("%s: %v", l, err)
			}
		}
	}
	candidate := func() string { t.Helper(); return r.run("show") }

	r.run("configure", "set system host-name unfinished")
	run("configure", "show", "exit")
	if asked != 0 || !strings.Contains(out.String(), "somebody else") || !strings.Contains(candidate(), "unfinished") {
		t.Errorf("who only looks: asked %d times, %s, left %s", asked, out.String(), candidate())
	}
	run("configure", "set system login message xx", "commit", "exit")
	if asked != 0 {
		t.Error("asked after a commit")
	}
	run("configure", "set system login message yy", "exit")
	if asked != 1 || strings.Contains(candidate(), "message yy") {
		t.Errorf("asked %d times, left %s", asked, candidate())
	}
}

func TestOperationalCommandWhileConfiguring(t *testing.T) {
	r := newRig(t)
	r.run("configure")
	r.contains(r.run("run show interfaces"), "eth0")
	r.fails("ping 192.0.2.9", "use: run ping 192.0.2.9")
	r.fails("clear system lockout", "use: run clear system lockout")
	r.fails("nonsense", "unknown command: nonsense")
	if !r.configuring {
		t.Error("no longer configuring")
	}
}
