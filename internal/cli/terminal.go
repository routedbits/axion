package cli

import (
	"context"
	"errors"
	"io"
	"strings"

	"golang.org/x/term"

	"github.com/jvoss/axion/internal/api"
	"github.com/jvoss/axion/internal/client"
)

const (
	keyTab       = '\t'
	loginRetries = 3
)

// Interact runs an interactive session on a terminal in raw mode.
func Interact(ctx context.Context, c *client.Client, rw io.ReadWriter) error {
	t := term.NewTerminal(newKeys(rw), "")
	s := &Shell{Client: c, Out: t, Open: OpenImage}
	session, err := login(ctx, c, t)
	if err != nil {
		return err
	}
	s.User = session.User
	s.Confirm = func(q string) bool {
		t.SetPrompt(q + " [yes,no] (no) ")
		l, err := t.ReadLine()
		return err == nil && strings.EqualFold(strings.TrimSpace(l), "yes")
	}
	s.ReadBlock = func() (string, error) {
		t.SetPrompt("")
		var b strings.Builder
		for {
			l, err := t.ReadLine()
			if errors.Is(err, io.EOF) {
				return b.String(), nil
			}
			if err != nil && !errors.Is(err, term.ErrPasteIndicator) {
				return "", err
			}
			b.WriteString(l + "\n")
		}
	}
	reading := false // keys mean something else while a command asks questions
	t.AutoCompleteCallback = func(line string, pos int, key rune) (string, int, bool) {
		if !reading {
			return "", 0, false
		}
		return s.key(ctx, line, pos, key)
	}
	for {
		s.Host = "axion"
		if i, err := client.Get[api.Info](ctx, c, "/v1/system", nil); err == nil {
			s.Host = i.Hostname
		}
		t.SetPrompt(s.Prompt())
		reading = true
		line, err := t.ReadLine()
		reading = false
		switch {
		case errors.Is(err, io.EOF) && s.configuring:
			err = s.leave(ctx)
		case err != nil && !errors.Is(err, term.ErrPasteIndicator):
			if errors.Is(err, io.EOF) {
				err = nil
			}
			return errors.Join(err, c.Do(ctx, "POST", "/v1/logout", nil, nil, nil))
		default:
			err = s.Run(ctx, line)
		}
		if errors.Is(err, ErrExit) {
			return c.Do(ctx, "POST", "/v1/logout", nil, nil, nil)
		}
		if err != nil {
			s.printf("error: %v\n", err)
		}
		if client.IsUnauthorized(err) {
			return err
		}
	}
}

func login(ctx context.Context, c *client.Client, t *term.Terminal) (api.Session, error) {
	s, err := client.Get[api.Session](ctx, c, "/v1/session", nil)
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
