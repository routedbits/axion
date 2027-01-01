package cli

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestLongOutput(t *testing.T) {
	cl, _ := socket(t)
	c := newConsole()
	c.columns, c.lines = 100, 6
	done := make(chan error, 1)
	go func() { done <- Interact(context.Background(), cl, c, nil) }()
	c.waitFor(t, "root@r1> ")

	const stop, last = " more: ", "SSH host key:"
	// type runs a command and returns its output up to some text.
	enter := func(keys, until string) string {
		t.Helper()
		c.mu.Lock()
		c.out.Reset()
		c.mu.Unlock()
		c.press(t, keys)
		c.waitFor(t, until)
		return c.text()
	}
	if s := enter("show system\r", stop); strings.Contains(s, last) || strings.Count(s, "\r\n") != 1+5 { // with the command itself
		t.Errorf("not one page: %q", s)
	}
	if s := enter("\r", stop); strings.Count(s, "\n") != 1 {
		t.Errorf("not one line: %q", s)
	}
	enter("x", "") // does nothing
	if s := enter("G", "root@r1> "); !strings.Contains(s, last) || strings.Contains(s, stop) {
		t.Errorf("not the rest: %q", s)
	}
	enter("show system\r", stop)
	if s := enter("q", "root@r1> "); strings.Contains(s, last) || strings.Contains(s, "error") {
		t.Errorf("not the end: %q", s)
	}
	enter("show system\r", stop)
	enter("\x03", "root@r1> ")
	for _, line := range []string{"show system | no-more", "show system | match key | no-more", "show bgp summary | match nothing"} {
		if s := enter(line+"\r", "root@r1> "); strings.Contains(s, stop) {
			t.Errorf("%s stops: %q", line, s)
		}
	}
	// The next routes are loaded when the user gets there.
	if s := enter("show route\r", "root@r1> "); !strings.Contains(s, "10.0.0.0/8") || !strings.Contains(s, "11.0.0.0/8") || strings.Contains(s, "are shown") {
		t.Errorf("not all routes: %q", s)
	}
	enter("show metrics\r", stop)
	enter("q", "root@r1> ")
	enter("configure\r", "root@r1# ")
	enter("run show system\r", stop)
	if s := enter("G", "root@r1# "); strings.Contains(s, "error") {
		t.Errorf("%q", s)
	}
	enter("exit\r", "root@r1> ")
	// Going back shows all of it on another screen, and so does a search.
	const own, back = "\x1b[?1049h", "\x1b[?1049l"
	enter("show system\r", stop)
	if s := enter("\x1b[B", stop); strings.Count(s, "\n") != 1 || strings.Contains(s, own) {
		t.Errorf("down is not one line: %q", s)
	}
	enter("\x1b[A", "arrows, ")
	if s := enter("\x1b[F", "100%"); !strings.Contains(s, last) {
		t.Errorf("not the end: %q", s)
	}
	if s := enter("q", "root@r1> "); !strings.Contains(s, back) {
		t.Errorf("%q", s)
	}
	enter("show system\r", stop)
	enter("/", "Search: _")
	enter("ssh hosx\x7ft\r", "\x1b[7mSSH host\x1b[0m")
	enter("n", `No more "ssh host" below`)
	enter("N", `No more "ssh host" above`)
	enter("/\x1b", "arrows, ") // never mind
	enter("q", "root@r1> ")

	enter("show system\r", stop)
	_ = c.keys.Close() // the user is gone
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("still waits for a key")
	}
}

// TestHistory has only commands, not blank lines or answers to questions.
func TestHistory(t *testing.T) {
	cl, m := socket(t)
	c := newConsole()
	c.columns, c.lines = 100, 60
	done := make(chan error, 1)
	go func() { done <- Interact(context.Background(), cl, c, nil) }()
	c.waitFor(t, "root@r1> ")
	const up = "\x1b[A"
	c.press(t, "show rpki\rshow bmp\rshow bmp\r\r   \r\rrequest system reboot\r")
	c.waitFor(t, "(no) ")
	c.press(t, "no\r\r")
	c.press(t, up+up+up+" | match first\r") // reboot, bmp, rpki
	c.waitFor(t, "show rpki | match first")
	c.press(t, up+up+up+" | match second\r") // that, reboot, bmp
	c.waitFor(t, " | match second")
	if drawn := regexp.MustCompile(` *\x1b\[\d+D`).ReplaceAllString(c.text(), ""); !strings.Contains(drawn, "show bmp | match second") {
		t.Errorf("not the third last command: %q", drawn)
	}
	c.press(t, "exit\r")
	if err := within(t, done); err != nil {
		t.Error(err)
	}
	if len(m.Calls) != 0 {
		t.Errorf("did %v", m.Calls)
	}

	h := &history{}
	for i := range 2 * maxHistory {
		h.Add(strings.Repeat("x", i+1))
	}
	if h.Len() != maxHistory || len(h.At(0)) != 2*maxHistory || len(h.At(maxHistory-1)) != maxHistory+1 {
		t.Errorf("%d lines", h.Len())
	}
}
