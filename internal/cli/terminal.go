package cli

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/supervise"
)

const (
	keyTab       = '\t'
	loginRetries = 3
)

// Terminal is a terminal in raw mode.
type Terminal interface {
	io.ReadWriter
	// Size returns columns and lines, or zeros if they are unknown.
	Size() (width, height int)
}

// size never returns zeros; a serial console does not know its size.
func size(t Terminal) (width, height int) {
	width, height = t.Size()
	if width < 20 || height < 5 {
		return 80, 24
	}
	return width, height
}

// crlf is output to a raw terminal without the line editor.
type crlf struct{ io.Writer }

func (w crlf) Write(p []byte) (int, error) {
	_, err := io.WriteString(w.Writer, strings.ReplaceAll(string(p), "\n", "\r\n"))
	return len(p), err
}

// forgetful is a history that stays empty.
type forgetful struct{}

func (forgetful) Add(string)    {}
func (forgetful) Len() int      { return 0 }
func (forgetful) At(int) string { panic("the history is empty") } // as documented

const maxHistory = 200

// history has the commands of a session, without empty lines and repetitions.
type history struct{ lines []string }

func (h *history) Add(line string) {
	n := len(h.lines)
	if line = strings.TrimSpace(line); line == "" || n > 0 && h.lines[n-1] == line {
		return
	}
	if n == maxHistory {
		h.lines = h.lines[1:]
	}
	h.lines = append(h.lines, line)
}
func (h *history) Len() int        { return len(h.lines) }
func (h *history) At(i int) string { return h.lines[len(h.lines)-1-i] }

// Command runs a single command on a terminal, with live displays and Ctrl-C.
func Command(ctx context.Context, c *client.Client, rw Terminal, line string, open Opener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	k := newKeys(rw)
	defer k.close()
	k.during(cancel)
	s := &Shell{Client: c, Out: crlf{rw}, Open: open, Confirm: func(string) bool { return true }, screen: &screen{rw, k}}
	defer s.release(ctx)
	if c.HasToken() {
		own, out := *c, s.Out // the others are not for two at a time
		supervise.Go("cli", func() { s.idle(ctx, &own, out, time.Minute) })
		other := *c
		supervise.Go("cli", func() { s.watch(ctx, &other) })
	}
	err := s.Run(ctx, line)
	if (err != nil || k.endsByHand() || k.ended() != nil) && c.HasToken() && !k.idled() {
		if over := s.over(ctx, c, false); over != nil {
			return Because(err, over)
		}
	}
	if k.idled() {
		s.release(ctx)
		return errors.Join(errIdle, c.LogoutIdle(context.WithoutCancel(ctx)))
	}
	return err
}

// Interact runs an interactive session on a terminal. open opens system
// images.
func Interact(ctx context.Context, c *client.Client, rw Terminal, open Opener) error {
	return interact(ctx, c, rw, open, time.Minute)
}

// interact has the unit of the time without a key as a parameter for tests.
func interact(ctx context.Context, c *client.Client, rw Terminal, open Opener, minute time.Duration) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	k := newKeys(rw)
	defer k.close()
	t := term.NewTerminal(k, "")
	commands := &history{}
	t.History = forgetful{} // but for commands
	s := &Shell{Client: c, Out: t, Open: open, screen: &screen{rw, k}, paging: true}
	defer s.release(ctx)
	session, err := login(ctx, c, t)
	if err != nil {
		return err
	}
	s.User = session.User
	s.welcome(ctx, session)
	if c.HasToken() { // without users, nobody has to log in
		own := *c // the other one is not for two at a time
		supervise.Go("cli", func() { s.idle(ctx, &own, t, minute) })
		other := *c
		supervise.Go("cli", func() { s.watch(ctx, &other) })
	}
	gone := false // the user, while a question waited
	s.Confirm = func(q string) bool {
		t.SetPrompt(q + " [yes,no] (no) ")
		l, err := t.ReadLine()
		gone = gone || errors.Is(err, io.EOF)
		return err == nil && !k.idled() && k.ended() == nil && strings.EqualFold(strings.TrimSpace(l), "yes")
	}
	pasting := false
	s.ReadBlock = func() (string, error) {
		pasting = true
		defer func() { pasting = false }()
		t.SetPrompt("")
		var b strings.Builder
		for {
			l, err := t.ReadLine()
			if errors.Is(err, io.EOF) {
				if k.gone() { // the rest of the text is missing
					return "", errUnfinished
				}
				return b.String(), nil
			}
			if err != nil && !errors.Is(err, term.ErrPasteIndicator) {
				return "", err
			}
			if b.WriteString(l + "\n"); b.Len() > api.MaxConfig {
				return "", errTooLong
			}
		}
	}
	reading := false // keys mean something else while a command asks questions
	t.AutoCompleteCallback = func(line string, pos int, key rune) (string, int, bool) {
		if pasting && key == '\t' { // it would be dropped, but zones consist of them
			return line[:pos] + "\t" + line[pos:], pos + 1, true
		}
		if !reading {
			return "", 0, false
		}
		return s.key(ctx, line, pos, key)
	}
	run := func(line string) error {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		k.during(cancel)
		defer k.during(nil)
		err := s.Run(ctx, line)
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			s.printf("^C\n")
			return nil
		}
		return err
	}
	for {
		if w, h := size(rw); t.SetSize(w, h) != nil {
			return io.ErrClosedPipe
		}
		s.Host = "axion"
		if i, err := client.Get[api.Info](ctx, c, "/v1/system", nil); err == nil {
			s.Host, s.deadline = i.Hostname, i.CommitDeadline
		}
		// The terminal counts everything in a prompt as part of one line.
		prompt := s.Prompt()
		if i := strings.LastIndexByte(prompt, '\n') + 1; i > 0 {
			s.printf("%s", prompt[:i])
			prompt = prompt[i:]
		}
		t.SetPrompt(prompt)
		// Everything else, like names and private keys, must not come back with the
		// arrow keys.
		reading, t.History = true, commands
		line, err := t.ReadLine()
		reading, t.History = false, forgetful{}
		if k.idled() { // the line editor may still have lines that were typed ahead
			err = errIdle
		}
		if over := k.ended(); over != nil {
			return over
		}
		switch {
		case errors.Is(err, io.EOF) && s.configuring && !k.gone():
			err = s.leave(ctx, s.Confirm)
		case err != nil && !errors.Is(err, term.ErrPasteIndicator):
			if errors.Is(err, io.EOF) {
				err = nil
			}
			s.release(ctx) // needs the login
			if errors.Is(err, errIdle) {
				return errors.Join(err, logout(ctx, c.LogoutIdle))
			}
			return errors.Join(err, logout(ctx, c.Logout))
		default:
			err = run(line)
		}
		if gone || errors.Is(err, ErrExit) {
			s.release(ctx)
			return logout(ctx, c.Logout)
		}
		if err != nil && c.HasToken() {
			err = Because(err, s.over(ctx, c, false))
		}
		if client.IsUnauthorized(err) {
			return err // whoever started this shows it
		}
		if err != nil {
			s.printf("error: %v\n", err)
		}
	}
}

// logout works after the end of a connection as well.
func logout(ctx context.Context, end func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return end(ctx)
}

func login(ctx context.Context, c *client.Client, t *term.Terminal) (api.Session, error) {
	s, err := client.Get[api.Session](ctx, c, "/v1/session", nil)
	if c.HasToken() {
		return s, err
	}
	if client.IsUnauthorized(err) {
		if b, berr := client.Get[api.Banner](ctx, c, "/v1/banner", nil); berr == nil {
			_, _ = io.WriteString(t, b.Text)
		}
	}
	for try := 0; client.IsUnauthorized(err) && try < loginRetries; try++ {
		t.SetPrompt("login: ")
		user, rerr := t.ReadLine()
		if rerr != nil {
			return s, rerr
		}
		if user = strings.TrimSpace(user); user == "" {
			try--
			continue
		}
		password, rerr := t.ReadPassword("Password: ")
		if rerr != nil {
			return s, rerr
		}
		if s, err = c.Login(ctx, user, password); err != nil {
			_, _ = io.WriteString(t, err.Error()+"\n")
		}
	}
	return s, err
}

// key handles Tab and "?".
func (s *Shell) key(ctx context.Context, line string, pos int, key rune) (string, int, bool) {
	head, tail := line[:pos], line[pos:]
	quoted := strings.Count(strings.ReplaceAll(head, `\"`, ""), `"`)%2 == 1
	switch {
	case key == '?' && !quoted:
		cands, _ := s.Complete(ctx, head)
		s.printf("%s", Help(cands))
		return line, pos, true
	case key == keyTab:
		head, cands := s.TabComplete(ctx, head)
		if len(cands) > 0 {
			s.printf("%s", Help(cands))
		}
		return head + tail, len(head), true
	}
	return "", 0, false
}
