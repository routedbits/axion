package cli

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/logs"
)

// The command line runs in the daemon for users of SSH, so nothing that they
// type may stop it or use it up.

func TestNothingToDisplay(t *testing.T) {
	r := newRig(t)
	r.fails("| display json", "missing command")
	r.run("configure")
	r.fails("run | display json", "missing command")
}

func TestBarsOfAnyWidth(t *testing.T) {
	s := &Shell{}
	for columns := -3; columns < 12; columns++ {
		for _, share := range []float64{-1, 0, 0.0001, 0.5, 0.9999, 1, 2} {
			if n := width(s.bar(share, columns)); n != max(columns, 0) {
				t.Errorf("%v of %d columns: %d", share, columns, n)
			}
		}
	}
}

// The line editor waits for the end of an escape sequence that has none.
func TestEndlessEscapeSequence(t *testing.T) {
	c, _ := socket(t)
	done := make(chan error, 1)
	go func() {
		done <- Interact(context.Background(), c, &typist{Reader: strings.NewReader("\x1b[" + strings.Repeat("1", 400))}, nil)
	}()
	if err := within(t, done); err == nil {
		t.Error("no error")
	}
}

// What is typed ahead ends with the session.
func TestReaderEndsWithSession(t *testing.T) {
	c, _ := socket(t)
	r, w := io.Pipe()
	if err := Command(context.Background(), c, &typist{Reader: r}, "show system", nil); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := io.WriteString(w, strings.Repeat("x", 4*maxTypeAhead))
		_ = w.Close()
		done <- err
	}()
	if err := within(t, done); err != nil {
		t.Error(err)
	}
}

// endless is input without end.
type endless struct{ read int }

func (e *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = "aaaaaaaaaaaaaaa\n"[(e.read+i)%16]
	}
	e.read += len(p)
	return len(p), nil
}

func TestLoadIsLimited(t *testing.T) {
	r := newRig(t)
	in := &endless{}
	err := r.Script(context.Background(), io.MultiReader(strings.NewReader("configure\nload merge\n"), in))
	if err == nil || !strings.Contains(err.Error(), "too long") || in.read > 2*api.MaxConfig {
		t.Errorf("read %d bytes, %v", in.read, err)
	}
	c, _ := socket(t)
	term := &typist{Reader: io.MultiReader(strings.NewReader("configure\rload merge\r"), &returns{&endless{}})}
	if err := Interact(context.Background(), c, term, nil); err != nil || !strings.Contains(term.out.String(), "error: the configuration is too long") {
		t.Errorf("no error (%v)", err)
	}
}

// returns makes lines like a terminal does, and ends right after the limit.
type returns struct{ in *endless }

func (r *returns) Read(p []byte) (int, error) {
	if r.in.read > api.MaxConfig+(1<<10) {
		return 0, io.EOF
	}
	n, err := r.in.Read(p)
	copy(p, strings.ReplaceAll(string(p[:n]), "\n", "\r"))
	return n, err
}

// Matching does not wait for the end, which some commands do not have.
func TestMatchWhileRunning(t *testing.T) {
	cl, m := socket(t)
	c := newConsole()
	c.columns, c.lines = 160, 60
	done := make(chan error, 1)
	go func() { done <- Interact(context.Background(), cl, c, nil) }()
	c.waitFor(t, "> ")
	c.press(t, "monitor log | match need\r")
	time.Sleep(100 * time.Millisecond)
	m.Log.Append(logs.Entry{Time: time.Now(), Source: "x", Message: "hay"})
	m.Log.Append(logs.Entry{Time: time.Now(), Source: "x", Message: "a NEEDLE"})
	c.waitFor(t, "a NEEDLE")
	if strings.Contains(c.text(), "hay") {
		t.Error("shows other lines")
	}
	c.press(t, "\x03")
	c.press(t, "exit\r")
	if err := within(t, done); err != nil {
		t.Error(err)
	}
}

func TestLongLinesAreMatchedInParts(t *testing.T) {
	var out strings.Builder
	w := &matcher{out: &out, text: "x"}
	for range 100 {
		_, _ = io.WriteString(w, strings.Repeat("x", 10<<10))
		if len(w.line) > maxLine {
			t.Fatalf("%d bytes are kept", len(w.line))
		}
	}
	w.end()
	if out.Len() != 1000<<10 {
		t.Errorf("%d bytes", out.Len())
	}
}

// Whoever has no valid login any more is not asked for another one: that would
// come from the local socket, where nobody counts the failures.
func TestNoLoginWithOldToken(t *testing.T) {
	r := newRig(t)
	r.run("configure", "set system login user jo class super-user", `set system login user jo authentication plain-text-password "why? because"`, "commit")
	r.Client.SetToken("old")
	term := &typist{Reader: strings.NewReader("jo\rwhy? because\r")}
	if err := Interact(context.Background(), r.Client, term, nil); !client.IsUnauthorized(err) || strings.Contains(term.out.String(), "login:") {
		t.Errorf("%v\n%s", err, term.out.String())
	}
}

// Texts of other servers, such as the one for backups, reach the terminal.
func TestNoControlCharactersFromTheRouter(t *testing.T) {
	const evil = `{"error":"a\u001b]0;owned\u0007\u001B[2J b\\u001b \u009b` + "\u009b" + `c\"\n"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, evil)
	}))
	defer srv.Close()
	err := client.At(srv.URL).Do(context.Background(), "GET", "/", nil, nil, nil)
	if want := "a ]0;owned  [2J b\\u001b   c\"\n"; err == nil || err.Error() != want {
		t.Errorf("got %q", err)
	}
}
