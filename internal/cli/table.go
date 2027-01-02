package cli

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/vrf"
)

// field is a column of a list, which has one line for each entry. A command says in one
// place what its columns are called, and what happens if the terminal is too narrow.
type field struct {
	name  string
	right bool // for numbers
	// rank decides what is left out first: the highest. Columns with 0 stay. Those of the
	// same rank go together.
	rank int
	// shorten is for long texts. They are shortened before they are left out.
	shorten func(text string, columns int) string
	// least is how many columns of a text are kept until it is the turn of a rank.
	least map[int]int
	// usual leaves the column out, on any terminal, if no line has anything else.
	usual string
}

// lasting and description are the same in all lists. Numbers have ranks from 4 to 8: a
// description is first shortened to 40 columns, then they are left out, then it shrinks to
// 20, and then the time goes.
var (
	lasting     = field{name: "For", rank: 2}
	description = field{name: "Description", rank: 1, shorten: cutEnd, least: map[int]int{9: 40, 3: 20}}
	instance    = field{name: "Instance", usual: vrf.Default}
	// checksum has enough for a comparison by eye on any terminal, and all of it in a pipe.
	checksum = field{name: "SHA-256", rank: 5, shorten: cutEnd, least: map[int]int{8: minText}}
)

const (
	gap        = 2   // between columns
	minText    = 12  // columns that a shortened text needs to be of use
	oneAddress = 41  // columns for the longest address, and a sign that there are more
	none       = "-" // what is unknown or does not apply
)

// oneLine is for texts of people, who may have pasted several lines.
var oneLine = strings.NewReplacer("\n", " ", "\t", " ")

// list prints a line for each entry that says everything about it, so that "| match" and
// people find it in one place. Nothing is wrapped. What may neither be shortened nor left
// out makes the lines longer than the terminal.
func (s *Shell) list(fields []field, rows [][]string) {
	if len(rows) == 0 {
		s.printf("None.\n")
		return
	}
	rows = each(rows, func(r []string) []string {
		r = slices.Clone(r)
		for i, c := range r {
			r[i] = cmp.Or(oneLine.Replace(c), none)
		}
		return r
	})
	widths := fit(fields, rows, s.columns())
	line := func(cell func(i int) string) {
		var b strings.Builder
		for i, f := range fields {
			w, c := widths[i], cell(i)
			if w == 0 {
				continue
			}
			if width(c) > w { // only if it can be shortened
				c = f.shorten(c, w)
			}
			fill := strings.Repeat(" ", w-width(c))
			if b.Len() > 0 {
				b.WriteString(strings.Repeat(" ", gap))
			}
			if f.right {
				c, fill = fill, c
			}
			b.WriteString(c)
			b.WriteString(fill)
		}
		s.printf("%s\n", strings.TrimRight(b.String(), " "))
	}
	line(func(i int) string { return fields[i].name })
	for _, r := range rows {
		line(func(i int) string { return r[i] })
	}
}

// sorted is a list in the order of what its lines are about: addresses or names, and the default
// instance before others.
func (s *Shell) sorted(fields []field, rows [][]string) {
	slices.SortStableFunc(rows, func(a, b []string) int { return slices.CompareFunc(a, b, compareCells) })
	s.list(fields, rows)
}

func compareCells(a, b string) int {
	if a == b {
		return 0
	}
	a, b = strings.TrimSpace(a), strings.TrimSpace(b) // some are indented
	address := func(s string) netip.Addr {            // or the start of a prefix
		s, _, _ = strings.Cut(s, "/")
		a, _ := netip.ParseAddr(s)
		return a
	}
	if a == vrf.Default || b == vrf.Default {
		return map[bool]int{true: -1, false: 1}[a == vrf.Default]
	}
	if _, err := net.ParseMAC(a); err == nil { // has hexadecimal numbers
		return cmp.Compare(a, b)
	}
	return cmp.Or(address(a).Compare(address(b)), compareNames(a, b))
}

// compareNames compares numbers in names by their value: eth1.100, eth2, eth10, eth10.100.
func compareNames(a, b string) int {
	next := func(s string) (part, rest string, number bool) {
		isDigit := func(r rune) bool { return r >= '0' && r <= '9' }
		if i := strings.IndexFunc(s, func(r rune) bool { return !isDigit(r) }); i != 0 {
			if i < 0 {
				i = len(s)
			}
			return s[:i], s[i:], true
		}
		if i := strings.IndexFunc(s, isDigit); i > 0 {
			return s[:i], s[i:], false
		}
		return s, "", false
	}
	for x, y := a, b; x != "" && y != ""; {
		p, restX, m := next(x)
		q, restY, n := next(y)
		c := cmp.Compare(p, q)
		if m && n {
			p, q = strings.TrimLeft(p, "0"), strings.TrimLeft(q, "0")
			c = cmp.Or(cmp.Compare(len(p), len(q)), cmp.Compare(p, q))
		}
		if c != 0 {
			return c
		}
		x, y = restX, restY
	}
	return cmp.Compare(a, b)
}

// entries is a command that lists everything of a kind, or has the details of those with a name.
func entries[T any](c command, path string, name func(T) string, list func(*Shell, []T), details func(*Shell, T)) *command {
	get := func(s *Shell, ctx context.Context) ([]T, error) { return client.Get[[]T](ctx, s.Client, path, nil) }
	c.data = true
	c.run = func(s *Shell, ctx context.Context, args []string) error {
		if len(args) > 1 {
			return fmt.Errorf("unexpected argument: %s", args[1])
		}
		l, err := get(s, ctx)
		if err != nil {
			return err
		}
		if len(args) == 0 {
			return s.show(l, func() { list(s, l) })
		}
		if l = slices.DeleteFunc(l, func(x T) bool { return name(x) != args[0] }); len(l) == 0 {
			return fmt.Errorf("there is no %s", args[0])
		}
		return s.show(l, func() {
			for i, x := range l {
				if i > 0 {
					s.printf("\n")
				}
				s.title(name(x), "")
				details(s, x)
			}
		})
	}
	c.complete = func(s *Shell, ctx context.Context, args []string) (out []config.Candidate) {
		if len(args) > 0 {
			return nil
		}
		l, _ := get(s, ctx) // only a convenience
		for _, x := range l {
			if w := (config.Candidate{Word: name(x), Help: "Its details"}); !slices.Contains(out, w) {
				out = append(out, w)
			}
		}
		return out
	}
	return &c
}

// each makes the lines of a list.
func each[T any](l []T, cells func(T) []string) [][]string {
	rows := make([][]string, len(l))
	for i, x := range l {
		rows[i] = cells(x)
	}
	return rows
}

// fit returns how wide the columns are, and 0 for those that are left out.
func fit(fields []field, rows [][]string, limit int) []int {
	widths := make([]int, len(fields))
	highest := 0
	for i, f := range fields {
		if f.usual != "" && !slices.ContainsFunc(rows, func(r []string) bool { return r[i] != f.usual }) {
			continue
		}
		widths[i] = width(f.name)
		for _, r := range rows {
			widths[i] = max(widths[i], width(r[i]))
		}
		highest = max(highest, f.rank)
		for rank := range f.least {
			highest = max(highest, rank)
		}
	}
	if limit == 0 {
		return widths
	}
	whole := slices.Clone(widths)
	left := func(widths []int) int {
		n := limit + gap
		for _, w := range widths {
			if w > 0 {
				n -= w + gap
			}
		}
		return n
	}
	spare := func() int { return left(widths) }
	for rank := highest; rank > 0 && spare() < 0; rank-- {
		for i, f := range fields {
			w, least := widths[i], f.least[rank]
			switch {
			case w == 0:
			case least > 0:
				widths[i] = max(w+min(0, spare()), min(w, least))
			case f.rank != rank:
			case f.shorten != nil && w+min(0, spare()) >= minText:
				widths[i] = w + min(0, spare())
			default:
				widths[i] = 0
			}
		}
	}
	// What was left out last may have made room for what went before it. A number only comes
	// back if all do that are more important. A text needs more room than others, and does not
	// keep them away.
	for rank, full := 1, false; rank <= highest && !full; rank++ {
		more, number := slices.Clone(widths), false
		for i, f := range fields {
			if f.rank == rank && widths[i] == 0 && whole[i] > 0 {
				more[i] = whole[i]
				if f.shorten != nil {
					more[i] = min(whole[i], minText)
				} else {
					number = true
				}
			}
		}
		if left(more) >= 0 {
			widths = more
		} else {
			full = number
		}
	}
	for i, f := range fields {
		if f.shorten != nil && widths[i] > 0 {
			widths[i] = min(whole[i], widths[i]+max(0, spare()))
		}
	}
	return widths
}

// cutEnd shortens a text.
func cutEnd(text string, columns int) string {
	return strings.TrimRight(clip(text, columns-1), " ") + "…"
}

// cutWords shortens a list without leaving a part of a number, which would look like
// another one.
func cutWords(text string, columns int) string {
	text = clip(text, columns-1)
	return text[:strings.LastIndexByte(text, ' ')+1] + "…"
}

// columns is how much fits on a line, or 0 without a limit: what goes to a file or
// a program does not depend on a terminal, and "| match" searches everything.
func (s *Shell) columns() int {
	if s.screen == nil || s.whole {
		return 0
	}
	columns, _ := size(s.screen)
	return columns
}

// copied are the facts that somebody copies. They stay on one line on any terminal.
var copied = []string{"Public key:", "DS:"}

// pairs prints names, each with a text that may be longer than a line: the rest goes below it.
// So do further lines of a text, which could look like other facts otherwise.
func (s *Shell) pairs(l [][2]string) {
	first := gap
	for _, x := range l {
		first = max(first, width(x[0])+gap)
	}
	for _, x := range l {
		lines := strings.Split(x[1], "\n")
		if limit := s.columns(); limit > 0 && !slices.Contains(copied, strings.TrimSpace(x[0])) {
			var wrapped []string
			for _, l := range lines {
				wrapped = append(wrapped, wrap(l, max(minText, limit-first))...)
			}
			lines = wrapped
		}
		for i, text := range lines {
			if i > 0 {
				x[0] = ""
			}
			s.printf("%s\n", strings.TrimRight(pad(x[0], first)+text, " "))
		}
	}
}

// The details of anything look the same: its name as the title, then what is known about it,
// in the order state, settings, counters, last error. Lists follow.

// title starts the details of something that has a name. What else identifies it stands behind.
func (s *Shell) title(name, rest string) {
	s.printf("%s%s\n", s.paint(bold, name), rest)
}

// facts prints those that have a value, below a title.
func (s *Shell) facts(l [][2]string) { s.known("  ", l) }

// summary prints facts about something that exists only once and has no title.
func (s *Shell) summary(l [][2]string) { s.known("", l) }

func (s *Shell) known(indent string, l [][2]string) {
	var out [][2]string
	for _, x := range l {
		if x[1] != "" {
			out = append(out, [2]string{indent + x[0] + ":", x[1]})
		}
	}
	s.pairs(out)
}

// lasts is a state and how long it lasts, if that is known.
func lasts(state, span string) string {
	if span == "" || span == none {
		return state
	}
	return state + " for " + span
}

// andMore ends a list that is cut, by how many are missing.
func andMore(n int) string {
	if n <= 0 {
		return ""
	}
	return fmt.Sprintf(", %d more", n)
}

// paragraph prints a text that may be longer than a line. Further lines start like the
// first one.
func (s *Shell) paragraph(text string) {
	limit := s.columns()
	if limit == 0 || width(text) <= limit {
		s.printf("%s\n", text)
		return
	}
	body := strings.TrimLeft(text, " ")
	start := text[:len(text)-len(body)]
	for _, l := range wrap(body, limit-len(start)) {
		s.printf("%s%s\n", start, l)
	}
}
