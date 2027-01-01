package cli

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"
)

// wide is a terminal of a certain size.
type wide struct {
	*typist
	width, height int
}

func (w wide) Size() (int, int) { return w.width, w.height }

func TestLogo(t *testing.T) {
	typed := func(r *rig, width, height int, keys string) string {
		t.Helper()
		term := wide{&typist{Reader: strings.NewReader(keys + "exit\r")}, width, height}
		if err := Interact(context.Background(), r.Client, term, OpenFile); err != nil {
			t.Fatal(err)
		}
		return term.out.String()
	}
	login := func(r *rig, width, height int) string { t.Helper(); return typed(r, width, height, "") }
	const block, particle = "█", "\x1b[38;5;33m"
	r := newRig(t)
	out := login(r, 80, 24)
	if !strings.Contains(out, block) || !strings.Contains(out, particle) || strings.Index(out, particle) > strings.Index(out, "cpu ") {
		t.Errorf("no logo above the status: %q", out)
	}
	for l := range strings.Lines(out[:strings.Index(out, "cpu ")]) {
		if n := width(strings.TrimRight(l, "\r\n")); n > 80 || !utf8.ValidString(l) {
			t.Errorf("%d columns: %q", n, l)
		}
	}
	for _, size := range [][2]int{{60, 24}, {80, 12}} {
		if out := login(r, size[0], size[1]); strings.Contains(out, particle) || !strings.Contains(out, "cpu ") {
			t.Errorf("logo on a terminal of %v", size)
		}
	}
	r.run("configure", `set system login message "Maintenance tonight"`, "commit")
	if out := login(r, 80, 24); strings.Contains(out, particle) || !strings.Contains(out, "Maintenance tonight") {
		t.Errorf("the message does not replace the logo: %q", out)
	}
	r.run("delete system login message", "set system login hide-status", "commit")
	if out := login(r, 80, 24); strings.Contains(out, particle) {
		t.Error("the logo is shown although the status is hidden")
	}

	// Without one at the login, what is left is that of the version.
	for command, want := range map[string]bool{
		"show system version": true, "show system version | display json": false, "show system version | match Kernel": false, "show system version | count": false, "show system": false,
	} {
		if got := strings.Contains(typed(r, 80, 24, command+"\r"), block); got != want {
			t.Errorf("%s: logo %v, want %v", command, got, want)
		}
	}
	if strings.Contains(r.run("run show system version"), block) {
		t.Error("the logo goes to a program")
	}
}
