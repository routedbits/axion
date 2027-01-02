package cli

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/client"
)

// console is a terminal whose user types when told to.
type console struct {
	io.Reader
	keys *io.PipeWriter

	columns, lines int

	mu  sync.Mutex
	out strings.Builder
}

func newConsole() *console {
	r, w := io.Pipe()
	return &console{Reader: r, keys: w, columns: 60, lines: 8}
}

func (c *console) Size() (width, height int) { return c.columns, c.lines }

func (c *console) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.out.Write(b)
}

func (c *console) text() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.out.String()
}

func (c *console) press(t *testing.T, keys string) {
	t.Helper()
	if _, err := io.WriteString(c.keys, keys); err != nil {
		t.Fatal(err)
	}
}

// waitFor waits for output that follows what was seen before.
func (c *console) waitFor(t *testing.T, want string) {
	t.Helper()
	for range 200 {
		if strings.Contains(c.text(), want) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no %q in %q", want, c.text())
}

func within(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("still running")
		return nil
	}
}

func TestLiveDisplay(t *testing.T) {
	c := newConsole()
	k := newKeys(c)
	s := &Shell{Out: io.Discard, screen: &screen{c, k}}
	frames, pressed := 0, make(chan byte, 1)
	done := make(chan error, 1)
	go func() {
		done <- s.live(context.Background(), time.Hour, func(context.Context) error {
			frames++
			s.printf("frame %d\n%s\n%s", frames, strings.Repeat("x", 100), strings.Repeat("line\n", 20))
			if frames == 2 {
				return errors.New("daemon restarts")
			}
			return nil
		}, func(b byte) { pressed <- b })
	}()
	c.waitFor(t, "frame 1")
	if strings.Contains(c.text(), strings.Repeat("x", 61)) || strings.Count(c.text(), "line") > 6 {
		t.Errorf("does not fit the screen: %q", c.text())
	}
	c.press(t, " ")
	c.waitFor(t, "PAUSED")
	c.press(t, " +")
	c.waitFor(t, "every 30m0s")
	c.press(t, "\x1b[A") // an arrow key is not three commands
	c.press(t, "s")
	if b := <-pressed; b != 's' {
		t.Errorf("got key %q", b)
	}
	c.waitFor(t, "frame 2")
	c.press(t, "q")
	if err := within(t, done); err != nil {
		t.Error(err)
	}
	if !strings.HasSuffix(c.text(), "\x1b[?25h\x1b[?1049l") {
		t.Error("the terminal was not restored")
	}
}

func TestLiveEndsWithTheUser(t *testing.T) {
	for name, leave := range map[string]func(c *console, cancel func()){
		"hang up": func(c *console, _ func()) { _ = c.keys.Close() },
		"cancel":  func(_ *console, cancel func()) { cancel() },
	} {
		t.Run(name, func(t *testing.T) {
			c := newConsole()
			s := &Shell{Out: io.Discard, screen: &screen{c, newKeys(c)}}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- s.live(ctx, time.Hour, func(context.Context) error { s.printf("shown"); return nil }, nil)
			}()
			c.waitFor(t, "shown")
			leave(c, cancel)
			if err := within(t, done); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestRefresh(t *testing.T) {
	cl, _ := socket(t)
	c := newConsole()
	done := make(chan error, 1)
	go func() { done <- Interact(context.Background(), cl, c, OpenFile) }()
	c.waitFor(t, "root@r1> ")
	c.press(t, "show interfaces | refresh 60\r")
	c.waitFor(t, "every 1m0s")
	c.press(t, "\x03") // interrupts the command, not the session
	c.waitFor(t, "\x1b[?1049l")
	c.press(t, "show system | no-more\r")
	c.waitFor(t, "Host name:")
	c.press(t, "show system | refresh x\r")
	c.waitFor(t, "from 1 to 60 seconds")
	c.press(t, "exit\r")
	if err := within(t, done); err != nil {
		t.Error(err)
	}
	if err := (&Shell{Client: cl, Out: io.Discard}).Run(context.Background(), "show system | refresh"); err == nil {
		t.Error("refreshing needs a terminal")
	}
}

func TestDrawing(t *testing.T) {
	s := &Shell{Out: io.Discard, screen: &screen{Terminal: newConsole()}}
	if got := s.bar(0.5, 4); got != "\x1b[32m██\x1b[0m\x1b[2m··\x1b[0m" {
		t.Errorf("half: %q", got)
	}
	if got := s.bar(7, 4); got != "\x1b[31m████\x1b[0m" {
		t.Errorf("too much: %q", got)
	}
	if got := s.bar(0.001, 4); !strings.Contains(got, "▏") {
		t.Errorf("a little must be visible: %q", got)
	}
	if got := sparkline([]float64{9, 0, 1, 2}, 3); got != "▁▅█" {
		t.Errorf("sparkline %q", got)
	}
	if got := sparkline([]float64{2.3, -1, 1}, 3); got != "█×▄" { // lost, after a quick answer
		t.Errorf("sparkline with a loss: %q", got)
	}
	if got := sparkline([]float64{-1, -1}, 3); got != " ××" {
		t.Errorf("sparkline with losses only: %q", got)
	}
	if got := sparkline([]float64{0}, 3); got != "  ▁" {
		t.Errorf("sparkline %q", got)
	}
	line := s.paint(red, "häß") + "lich"
	if width(line) != 7 || width(clip(line, 2)) != 2 || !strings.HasSuffix(clip(line, 2), "\x1b[0m") {
		t.Errorf("clip: %q", clip(line, 2))
	}
	var b strings.Builder
	s.Out = &b
	s.list([]field{{name: "Name"}, {name: "Count", right: true}, {name: "Text"}}, [][]string{{s.paint(green, "a"), "5", "x"}, {"b", "12345", "y"}})
	if got, want := b.String(), "Name  Count  Text\n\x1b[32ma\x1b[0m         5  x\nb     12345  y\n"; got != want {
		t.Errorf("list\n%q\n%q", got, want)
	}
}

func TestSorted(t *testing.T) {
	var b strings.Builder
	s := &Shell{Out: &b}
	s.sorted([]field{{name: "Address"}, {name: "Instance"}}, [][]string{{"2001:db8::1", "default"}, {"192.0.2.10", "blue"}, {"192.0.2.9", "default"}, {"192.0.2.10", "default"}})
	if got, want := strings.Join(strings.Fields(b.String()), " "), "Address Instance 192.0.2.9 default 192.0.2.10 default 192.0.2.10 blue 2001:db8::1 default"; got != want {
		t.Errorf("got %q", got)
	}
	names := []string{"default", "", "a2", "eth0", "eth1.100", "eth2", "eth10", "eth10.100", "eth10.1000", "eth10a", "wg0"}
	got := slices.Clone(names)
	slices.Reverse(got)
	if slices.SortFunc(got, compareCells); !slices.Equal(got, names) {
		t.Errorf("got %q", got)
	}
	if compareCells("02:00:00:00:00:9a", "02:00:00:00:00:10") <= 0 {
		t.Error("MAC addresses are not in order")
	}
}

// TestDashboardWithoutAnswers must not show a router full of zeros.
func TestDashboardWithoutAnswers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"authentication required"}`)
	}))
	defer srv.Close()
	done := make(chan error, 1)
	go func() { done <- Command(context.Background(), client.At(srv.URL), newConsole(), "monitor", nil) }()
	if err := within(t, done); err == nil || !strings.Contains(err.Error(), "authentication required") {
		t.Errorf("err = %v", err)
	}
}

// TestConfigurationPrompt: a line feed alone would leave the cursor where the
// line before has ended.
func TestConfigurationPrompt(t *testing.T) {
	cl, _ := socket(t)
	c := newConsole()
	done := make(chan error, 1)
	go func() { done <- Interact(context.Background(), cl, c, OpenFile) }()
	c.waitFor(t, "root@r1> ")
	c.press(t, "configure\r")
	c.waitFor(t, "[edit]\r\nroot@r1# ")
	c.press(t, "\r")
	c.waitFor(t, "[edit]\r\nroot@r1# \r\n[edit]\r\nroot@r1# ")
	const notice, prompt = "[rollback in 4m", ", \"commit\" keeps the changes]\x1b[0m\r\n[edit]\r\nroot@r1# "
	c.press(t, "commit confirmed 5\r")
	c.waitFor(t, notice)
	c.waitFor(t, prompt)
	c.press(t, "\r")
	c.waitFor(t, prompt+"\r\n\x1b[33m"+notice) // with every prompt
	c.press(t, "commit\r")
	c.waitFor(t, "commit complete\r\n[edit]\r\nroot@r1# ")
	c.press(t, "exit\rexit\r")
	if err := within(t, done); err != nil {
		t.Error(err)
	}
}
