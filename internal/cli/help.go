package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"

	"github.com/routedbits/axion/docs"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/schema"
)

// The manual consists of the documentation, which is part of the program, and
// of what commands and statements say about themselves.

const helpUsage = "usage: help [<topic> [<text>] | <command> | configuration <statement> | search <text>]"

func completeHelp(_ *Shell, _ context.Context, args []string) []config.Candidate {
	if len(args) > 0 {
		return nil
	}
	out := []config.Candidate{
		{Word: "configuration", Help: "Explain a statement: help configuration hold-time"},
		{Word: "search", Help: "Search the manual"},
	}
	for _, p := range docs.Pages() {
		out = append(out, config.Candidate{Word: p.Name, Help: p.Title})
	}
	return out
}

func help(s *Shell, ctx context.Context, args []string) error {
	if len(args) == 0 {
		return s.page(ctx, "Manual", s.contents)
	}
	what := strings.Join(args, " ")
	switch args[0] {
	case "configuration":
		if len(args) == 1 {
			return errors.New(helpUsage)
		}
		return s.helpStatement(ctx, args[1:])
	case "search":
		if len(args) == 1 {
			return errors.New(helpUsage)
		}
		return s.page(ctx, "Search: "+strings.Join(args[1:], " "), func() { s.search(docs.Pages(), strings.Join(args[1:], " ")) })
	}
	for _, p := range docs.Pages() {
		if p.Name != args[0] {
			continue
		}
		text := p.Text
		if len(args) > 1 {
			if text = matching(p, strings.Join(args[1:], " ")); text == "" {
				return fmt.Errorf("%s says nothing about %q, try: help search %s", p.Name, strings.Join(args[1:], " "), strings.Join(args[1:], " "))
			}
		}
		return s.page(ctx, p.Title, func() { s.markdown(text) })
	}
	for _, commands := range [][]*command{operationalCommands, configCommands} {
		if c := findCommand(commands, args); c != nil {
			return s.page(ctx, what, func() { s.helpCommand(what, c) })
		}
	}
	return s.helpStatement(ctx, args)
}

func (s *Shell) contents() {
	s.printf("%s\n\n", s.paint(bold, "Manual"))
	s.table(func(row func(...any)) {
		for _, p := range docs.Pages() {
			row("  help "+s.paint(cyan, p.Name), p.Title)
		}
	})
	s.printf("\n")
	s.table(func(row func(...any)) {
		row("  help bgp multihop", "What a page says about something")
		row("  help show route", "A command")
		row("  help configuration hold-time", "A statement of the configuration, wherever it is")
		row("  help search blackhole", "Search everything")
	})
	s.printf("\nPress ? at any place of a command for what may follow.\n")
}

// findCommand returns nil if a word is not exactly one command.
func findCommand(cmds []*command, words []string) *command {
	var c *command
	for _, w := range words {
		next, err := lookup(cmds, w)
		if err != nil {
			return nil
		}
		c, cmds = next, next.sub
	}
	return c
}

func (s *Shell) helpCommand(name string, c *command) {
	s.printf("%s\n\n  %s.\n", s.paint(bold, name), c.help)
	if c.data {
		s.printf("  Prints data for programs with: %s | display json\n", name)
	}
	if c.run != nil {
		s.printf("  Shows what to send to the API for it with: %s | display request\n", name)
	}
	list := func(title string, rows [][2]string) {
		if len(rows) == 0 {
			return
		}
		s.printf("\n%s\n\n", s.paint(bold, title))
		s.table(func(row func(...any)) {
			for _, r := range rows {
				row("  "+s.paint(cyan, r[0]), r[1])
			}
		})
	}
	var sub, opts [][2]string
	for _, x := range c.sub {
		sub = append(sub, [2]string{name + " " + x.name, x.help})
	}
	for _, x := range c.options {
		opts = append(opts, [2]string{strings.TrimSpace(x.name + " " + x.value), x.help})
	}
	list("Commands", sub)
	list("Options", opts)
	s.mentions(name)
}

func (s *Shell) helpStatement(ctx context.Context, path []string) error {
	l, err := client.Get[[]schema.Description](ctx, s.Client, "/v1/config/schema", url.Values{"path": path})
	if err != nil {
		return err
	}
	name := strings.Join(path, " ")
	if len(l) == 0 {
		return fmt.Errorf("there is no page, command or statement %q, try: help search %s", name, name)
	}
	return s.page(ctx, name, func() {
		for i, d := range l {
			if i > 0 {
				s.printf("\n")
			}
			s.statement(d)
		}
		last := l[0].Paths[0]
		s.mentions(last[len(last)-1])
	})
}

func (s *Shell) statement(d schema.Description) {
	line := func(path []string) string { return strings.TrimSpace(strings.Join(path, " ") + " " + d.Value) }
	s.printf("%s\n\n  %s.\n", s.paint(bold, line(d.Paths[0])), d.Help)
	if d.Required {
		s.printf("  It must be set.\n")
	}
	if len(d.Values) > 0 {
		s.printf("  Possible: %s\n", strings.Join(d.Values, ", "))
	}
	if d.Kind == "values" {
		s.printf("  Several values can be given: [ a b ]\n")
	}
	if len(d.Paths) > 1 {
		s.printf("\n%s\n\n", s.paint(bold, "The same at"))
		for _, p := range d.Paths[1:] {
			s.printf("  %s\n", strings.Join(p, " "))
		}
	}
	if len(d.Children) > 0 {
		s.printf("\n%s\n\n", s.paint(bold, "Statements"))
		s.table(func(row func(...any)) {
			for _, c := range d.Children {
				must := ""
				if c.Required {
					must = " (required)"
				}
				row("  "+s.paint(cyan, c.Name)+" "+c.Value, c.Help+must)
			}
		})
	}
}

// section is a part of a page below a heading.
type section struct{ title, text string }

func sections(p docs.Page) (out []section) {
	fenced := false
	for l := range strings.Lines(p.Text) {
		if strings.HasPrefix(l, "```") {
			fenced = !fenced
		}
		if !fenced && strings.HasPrefix(l, "#") {
			out = append(out, section{title: strings.TrimSpace(strings.TrimLeft(l, "#"))})
		}
		if len(out) > 0 {
			out[len(out)-1].text += l
		}
	}
	return out
}

func contains(text, what string) bool {
	return strings.Contains(strings.ToLower(text), strings.ToLower(what))
}

// matching returns the sections of a page that mention something.
func matching(p docs.Page, what string) string {
	var b strings.Builder
	for _, x := range sections(p) {
		if contains(x.text, what) {
			b.WriteString(x.text)
		}
	}
	return b.String()
}

// mentions points to the pages about a command or statement.
func (s *Shell) mentions(name string) {
	var pages []string
	for _, p := range docs.Pages() {
		if contains(p.Text, name) {
			pages = append(pages, p.Name)
		}
	}
	if len(pages) == 0 {
		return
	}
	s.printf("\n%s\n\n", s.paint(bold, "In the manual"))
	for _, p := range pages {
		s.printf("  help %s %q\n", p, name)
	}
}

func (s *Shell) search(pages []docs.Page, what string) {
	found := false
	for _, p := range pages {
		for _, x := range sections(p) {
			var lines []string
			for l := range strings.Lines(x.text) {
				if contains(l, what) && !strings.HasPrefix(l, "#") {
					lines = append(lines, strings.TrimSpace(l))
				}
			}
			if len(lines) == 0 && !contains(x.title, what) {
				continue
			}
			found = true
			s.printf("%s  %s\n", s.paint(cyan, "help "+p.Name), s.paint(bold, x.title))
			for _, l := range lines[:min(len(lines), 3)] {
				s.printf("    %s\n", s.inline(l))
			}
		}
	}
	if !found {
		s.printf("Nothing about %q.\n", what)
	}
}

// markdown prints the part of Markdown that the documentation uses.
func (s *Shell) markdown(text string) {
	columns := 100
	if s.screen != nil {
		w, _ := size(s.screen)
		columns = min(w, columns)
	}
	var paragraph string
	var rows [][]string
	flush := func() {
		if paragraph != "" {
			first, rest := "", ""
			if strings.HasPrefix(paragraph, "* ") || numbered(paragraph) {
				rest = "  "
			}
			for _, l := range wrap(s.inline(paragraph), columns-len(rest)) {
				s.printf("%s%s\n", first, l)
				first = rest
			}
			paragraph = ""
		}
		if rows != nil {
			s.grid(rows, columns)
			rows = nil
		}
	}
	fenced := false
	for l := range strings.Lines(text) {
		l = strings.TrimRight(l, "\n")
		trimmed := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "```"):
			flush()
			fenced = !fenced
		case fenced:
			s.printf("    %s\n", s.paint(green, l))
		case strings.HasPrefix(l, "#"):
			flush()
			s.printf("%s\n", s.paint(bold, strings.ToUpper(strings.TrimSpace(strings.TrimLeft(l, "#")))))
		case trimmed == "":
			flush()
			s.printf("\n")
		case strings.HasPrefix(l, "|"):
			if strings.Trim(l, "|-: ") == "" {
				if len(rows) == 1 && strings.Join(rows[0], "") == "" {
					rows = [][]string{} // a table without a heading
				}
				continue
			}
			cells := strings.Split(strings.ReplaceAll(strings.Trim(l, "|"), `\|`, "\x00"), "|")
			for i, c := range cells {
				cells[i] = s.inline(strings.ReplaceAll(strings.TrimSpace(c), "\x00", "|"))
			}
			rows = append(rows, cells)
		case strings.HasPrefix(l, "* ") || numbered(l):
			flush()
			paragraph = l
		default:
			paragraph = strings.TrimSpace(paragraph + " " + trimmed)
		}
	}
	flush()
}

func numbered(l string) bool {
	return len(l) > 3 && l[0] >= '0' && l[0] <= '9' && l[1] == '.' && l[2] == ' '
}

// inline handles code, emphasis and links within a line.
func (s *Shell) inline(l string) string {
	var b strings.Builder
	for l != "" {
		switch {
		case strings.HasPrefix(l, "**"):
			if in, rest, ok := strings.Cut(l[2:], "**"); ok {
				b.WriteString(s.paint(bold, in))
				l = rest
				continue
			}
		case l[0] == '`':
			if in, rest, ok := strings.Cut(l[1:], "`"); ok {
				b.WriteString(s.paint(cyan, in))
				l = rest
				continue
			}
		case l[0] == '[':
			if in, rest, ok := strings.Cut(l[1:], "]("); ok {
				if target, rest, ok := strings.Cut(rest, ")"); ok && !strings.ContainsAny(in, "[]") {
					b.WriteString(in)
					if page, _, _ := strings.Cut(target, ".md"); !strings.Contains(target, "/") && page != target {
						b.WriteString(" (help " + page + ")")
					} else if strings.Contains(target, "://") {
						b.WriteString(" (" + target + ")")
					}
					l = rest
					continue
				}
			}
		}
		b.WriteByte(l[0])
		l = l[1:]
	}
	return b.String()
}

// wrap breaks a text into lines. Colors never include a space that matters:
// they are closed and opened again around a break.
func wrap(text string, columns int) (out []string) {
	line, color := "", ""
	for _, w := range strings.Split(text, " ") {
		switch {
		case line == "":
			line = w
		case width(line)+1+width(w) > columns:
			if color != "" {
				line += "\x1b[0m"
			}
			out = append(out, line)
			line = color + w
		default:
			line += " " + w
		}
		for rest := w; ; {
			i := strings.IndexByte(rest, 0x1b)
			if i < 0 {
				break
			}
			end := i + strings.IndexByte(rest[i:], 'm') + 1
			if color = rest[i:end]; color == "\x1b[0m" {
				color = ""
			}
			rest = rest[end:]
		}
	}
	return append(out, line)
}

// grid prints a table whose last column is wrapped to fit.
func (s *Shell) grid(rows [][]string, columns int) {
	var widths []int
	for _, r := range rows {
		for i, c := range r {
			if i == len(widths) {
				widths = append(widths, 0)
			}
			widths[i] = max(widths[i], width(c))
		}
	}
	for len(widths) > 0 {
		before := 0
		for _, w := range widths[:len(widths)-1] {
			before += w + 2
		}
		last := max(columns-before-2, 20)
		// Wide first columns are cut to half of the screen, not beyond.
		if before > columns/2 && len(widths) > 1 {
			widest := slices.Index(widths[:len(widths)-1], slices.Max(widths[:len(widths)-1]))
			if w := max(12, widths[widest]-(before-columns/2)); w < widths[widest] {
				widths[widest] = w
				continue
			}
		}
		widths[len(widths)-1] = last
		break
	}
	for _, r := range rows {
		cells, height := make([][]string, len(r)), 0
		for i, c := range r {
			cells[i] = wrap(c, widths[i])
			height = max(height, len(cells[i]))
		}
		for y := range height {
			line := " "
			for i := range cells {
				c := ""
				if y < len(cells[i]) {
					c = cells[i][y]
				}
				line += " " + pad(c, widths[i]) + " "
			}
			s.printf("%s\n", strings.TrimRight(line, " "))
		}
	}
}

// page shows a text and lets the user move through it if it is longer than the
// screen.
func (s *Shell) page(ctx context.Context, title string, write func()) error {
	if s.screen == nil || s.plain {
		write()
		return nil
	}
	out := s.Out
	var b strings.Builder
	s.Out = &b
	write()
	s.Out = out
	lines := strings.Split(strings.TrimRight(b.String(), "\n"), "\n")
	if _, h := size(s.screen); len(lines) < h-1 {
		s.printf("%s", b.String())
		return nil
	}
	pressed, done := s.screen.keys.watch()
	defer done()
	_, _ = io.WriteString(s.screen, "\x1b[?1049h\x1b[?25l")
	defer func() { _, _ = io.WriteString(s.screen, "\x1b[?25h\x1b[?1049l") }()
	at, escape := 0, ""
	for {
		_, h := size(s.screen)
		body := h - 1
		at = max(0, min(at, len(lines)-body))
		end := min(at+body, len(lines))
		_, _ = io.WriteString(s.screen, s.frame(strings.Join(lines[at:end], "\n"),
			fmt.Sprintf(" %s  |  %d%%  |  q quit  space/b page  up/down line  g/G start/end ", title, end*100/len(lines))))
		var b byte
		select {
		case <-ctx.Done():
			return nil // Ctrl-C
		case k, more := <-pressed:
			if !more {
				return nil
			}
			b = k
		}
		key := string(b)
		if escape != "" || b == 0x1b { // arrow keys are three bytes, page keys four
			escape += key
			if len(escape) < 3 || escape[len(escape)-1] >= '0' && escape[len(escape)-1] <= '9' {
				continue
			}
			key, escape = escape, ""
		}
		switch key {
		case "q", "Q":
			return nil
		case " ", "f", "\x1b[6~":
			at += body - 1
		case "b", "\x1b[5~":
			at -= body - 1
		case "j", "\r", "\x1b[B", "\x1bOB":
			at++
		case "k", "\x1b[A", "\x1bOA":
			at--
		case "g", "\x1b[H":
			at = 0
		case "G", "\x1b[F":
			at = len(lines)
		}
	}
}
