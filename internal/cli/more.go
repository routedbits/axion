package cli

import (
	"bytes"
	"context"
	"io"
	"strings"
)

// pager is output that stops whenever the screen is full. Unlike the manual, it
// stays in the history of the terminal, to scroll back and to copy. Who wants to
// go back or to search gets all of it in a viewer.
type pager struct {
	s    *Shell
	ctx  context.Context
	out  io.Writer
	line []byte   // so far, without its end
	rows int      // since the user has pressed a key
	all  bool     // do not stop any more
	past []string // all lines, for the viewer
	view string   // the key that asked for the viewer
	at   int      // first line on the screen at that time
	quit bool     // the user has seen enough
}

func (m *pager) Write(b []byte) (int, error) {
	for l := range bytes.Lines(b) {
		m.line = append(m.line, l...)
		if l[len(l)-1] == '\n' {
			m.flush()
		}
	}
	return len(b), nil
}

// flush prints the line, after a stop if there is no room for it.
func (m *pager) flush() {
	line := m.line
	m.line = m.line[:0]
	if len(line) == 0 || m.quit {
		return
	}
	m.past = append(m.past, strings.TrimRight(string(line), "\n"))
	if m.view != "" {
		return
	}
	columns, lines := size(m.s.screen)
	rows := max(1, (width(strings.TrimRight(string(line), "\n"))+columns-1)/columns)
	if m.rows > 0 && m.rows+rows > lines-1 && !m.all {
		if m.wait(); m.quit {
			return
		} else if m.view != "" {
			m.at = max(0, len(m.past)-lines)
			return
		}
	}
	m.rows += rows
	_, _ = m.out.Write(line)
}

func (m *pager) wait() {
	pressed, done := m.s.screen.keys.watch()
	defer done()
	_, _ = io.WriteString(m.s.screen, m.s.paint(reverse, " more: space/enter forward, arrows, / search, G to the end, q quit "))
	defer func() { _, _ = io.WriteString(m.s.screen, "\r\x1b[K") }()
	var keys keyReader
	for {
		select {
		case <-m.ctx.Done(): // Ctrl-C
			m.quit = true
			return
		case b, ok := <-pressed:
			if !ok {
				m.quit = true
				return
			}
			switch key := keys.next(b); key {
			case "q", "Q":
				m.quit = true
			case " ", "f", keyPageDown:
				m.rows = 0
			case "\r", "\n", "j", keyDown:
				m.rows-- // room for one
			case "G", keyEnd:
				m.all = true
			case "b", "k", "g", "/", keyUp, keyPageUp, keyHome, keyLeft, keyRight:
				m.view = key
			default:
				continue
			}
			return
		}
	}
}

// pages tells whether the output of a command stops when the screen is full.
// That is for what shows a state, not for what runs until it is stopped.
func (s *Shell) pages(words []string) bool {
	if !s.paging || noMore(words) {
		return false
	}
	c, err := lookup(s.commands(), words[0])
	if err == nil && s.configuring && c.name == "run" && len(words) > 1 {
		c, err = lookup(operationalCommands, words[1])
	}
	return err == nil && c.name == "show"
}

func noMore(words []string) bool {
	for i, w := range words {
		if w == "|" && i+1 < len(words) && pipeName(words[i+1]) == "no-more" {
			return true
		}
	}
	return false
}

// paged runs f with output that stops when the screen is full.
func (s *Shell) paged(ctx context.Context, title string, f func() error) error {
	m := &pager{s: s, ctx: ctx, out: s.Out}
	s.Out = m
	defer func() { s.Out = m.out }()
	err := f()
	m.flush()
	if m.quit {
		return nil // whatever became of the rest
	}
	if m.view != "" {
		(&viewer{s: s, title: title, lines: m.past, at: m.at}).run(ctx, m.view)
	}
	return err
}
