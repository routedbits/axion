package cli

import (
	"fmt"
	"slices"
	"strings"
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
)

const (
	gap     = 2   // between columns
	minText = 12  // columns that a shortened text needs to be of use
	none    = "-" // what is unknown or does not apply
)

// list prints a line for each entry that says everything about it, so that "| match" and
// people find it in one place. Nothing is wrapped. What may neither be shortened nor left
// out makes the lines longer than the terminal.
func (s *Shell) list(fields []field, rows [][]string) {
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
	// What was left out last may have made room for what went before it.
	for rank := 1; rank <= highest; rank++ {
		more := slices.Clone(widths)
		for i, f := range fields {
			if f.rank == rank && widths[i] == 0 && whole[i] > 0 {
				more[i] = whole[i]
				if f.shorten != nil {
					more[i] = min(whole[i], minText)
				}
			}
		}
		if left(more) >= 0 {
			widths = more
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

// column is a heading, with what may happen to its column if the terminal is too
// narrow. Headings that are plain text always stay.
type column struct {
	name string
	// rank decides what is left out first: the highest. Columns with 0 stay.
	// Columns of the same rank go together.
	rank int
	// cut is for free text, which may lose its end.
	cut bool
}

func optional(rank int, name string) column { return column{name: name, rank: rank} }

// freeText is a column that is shortened first, and left out if that is not enough.
func freeText(rank int, name string) column { return column{name: name, rank: rank, cut: true} }

const (
	minCut  = 16 // columns that free text needs to be of use
	minWrap = 20 // columns that the last one needs to be continued on the next line
	indent  = 4  // of a line that continues the one before
)

// columns is how much fits on a line, or 0 without a limit: what goes to a file or
// a program does not depend on a terminal, and "| match" searches everything.
func (s *Shell) columns() int {
	if s.screen == nil || s.whole {
		return 0
	}
	columns, _ := size(s.screen)
	return columns
}

// grid is a table before it is printed.
type grid struct {
	spec   []column
	rows   [][]string
	widths []int
	right  []bool
}

// table prints rows in aligned columns. Numbers are aligned to the right. The
// first row may have columns as its cells. If the lines are too long for the
// terminal, it does the first of these that suffices: shorten free text and
// continue the last column on the next line, leave out optional columns, give
// long first cells a line of their own.
func (s *Shell) table(f func(row func(cells ...any))) {
	g := &grid{}
	f(func(cells ...any) {
		line := make([]string, len(cells))
		for i, c := range cells {
			if i == len(g.widths) {
				g.widths, g.right, g.spec = append(g.widths, 0), append(g.right, false), append(g.spec, column{})
			}
			switch c := c.(type) {
			case column:
				g.spec[i], line[i] = c, c.name
			case int, uint, uint16, uint32, uint64, int64, amounts:
				g.right[i] = true
				line[i] = fmt.Sprint(c)
			default:
				line[i] = fmt.Sprint(c)
			}
			g.widths[i] = max(g.widths[i], width(line[i]))
		}
		g.rows = append(g.rows, line)
	})
	g.fit(s.columns())
	for _, line := range g.lines(s.columns()) {
		s.printf("%s\n", line)
	}
}

// fit makes the table narrower.
func (g *grid) fit(limit int) {
	for limit > 0 && g.total() > limit {
		// Shrink what can be shrunk, the widest first.
		over := g.total() - limit
		var flexible []int
		room := 0
		least := make([]int, len(g.spec))
		for i, c := range g.spec {
			least[i] = g.least(i)
			if r := g.widths[i] - least[i]; r > 0 && (c.cut || i == len(g.spec)-1) {
				flexible, room = append(flexible, i), room+r
			}
		}
		if room >= over {
			for ; over > 0; over-- {
				widest := slices.MaxFunc(flexible, func(a, b int) int {
					return min(1, max(0, g.widths[a]-least[a]))*g.widths[a] - min(1, max(0, g.widths[b]-least[b]))*g.widths[b]
				})
				g.widths[widest]--
			}
			return
		}
		out := -1
		for i, c := range g.spec {
			if c.rank > 0 && (out < 0 || c.rank > g.spec[out].rank) {
				out = i
			}
		}
		if out < 0 {
			for _, i := range flexible {
				g.widths[i] = least[i]
			}
			return
		}
		rank := g.spec[out].rank
		for i := len(g.spec) - 1; i >= 0; i-- {
			if g.spec[i].rank == rank {
				g.remove(i)
			}
		}
	}
}

// least is the smallest useful width of a column.
func (g *grid) least(i int) int {
	switch {
	case g.spec[i].cut:
		return min(g.widths[i], max(minCut, width(g.spec[i].name)))
	case i == len(g.spec)-1 && !g.right[i]:
		longest := min(minWrap, g.widths[i])
		for _, r := range g.rows {
			if i < len(r) {
				for _, w := range strings.Fields(r[i]) {
					longest = max(longest, width(w))
				}
			}
		}
		return min(longest, g.widths[i])
	}
	return g.widths[i]
}

func (g *grid) total() int {
	n := gap * (len(g.widths) - 1)
	for _, w := range g.widths {
		n += w
	}
	return n
}

func (g *grid) remove(i int) {
	g.spec, g.widths, g.right = slices.Delete(g.spec, i, i+1), slices.Delete(g.widths, i, i+1), slices.Delete(g.right, i, i+1)
	for n, r := range g.rows {
		if i < len(r) {
			g.rows[n] = slices.Delete(r, i, i+1)
		}
	}
}

// lines returns the finished lines.
func (g *grid) lines(limit int) (out []string) {
	first := 0 // width of the first column, if long cells get a line of their own
	if over := g.total() - limit; limit > 0 && over > 0 {
		first = max(indent, g.widths[0]-over)
	}
	for _, r := range g.rows {
		if first > 0 && len(r) > 1 {
			if width(r[0]) > first {
				out = append(out, strings.TrimRight(r[0], " "))
				r = append([]string{""}, r[1:]...)
			}
			g.widths[0] = first
		}
		out = append(out, g.line(r)...)
	}
	return out
}

// line returns a row, with further lines if its last cell does not fit.
func (g *grid) line(r []string) []string {
	var b strings.Builder
	var more []string
	start := 0
	for i, c := range r {
		w := g.widths[i]
		if width(c) > w {
			if i == len(g.spec)-1 && !g.spec[i].cut {
				l := wrapWords(c, w)
				c, more = l[0], l[1:]
			} else if g.spec[i].cut {
				c = clip(c, w-1) + "…"
			}
		}
		fill := strings.Repeat(" ", max(0, w-width(c)))
		if g.right[i] {
			c = fill + c
		} else {
			c += fill
		}
		if i > 0 {
			b.WriteString(strings.Repeat(" ", gap))
			start += gap
		}
		b.WriteString(c)
		if i < len(r)-1 {
			start += w
		}
	}
	out := []string{strings.TrimRight(b.String(), " ")}
	for _, m := range more {
		out = append(out, strings.Repeat(" ", start)+m)
	}
	return out
}

// wrapWords breaks a text between words. Colors stay with their words.
func wrapWords(text string, columns int) (out []string) {
	line := ""
	for _, w := range strings.Split(text, " ") {
		switch {
		case line == "":
			line = w
		case width(line)+1+width(w) > columns:
			out, line = append(out, line), w
		default:
			line += " " + w
		}
	}
	return append(out, line)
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
	for _, l := range wrapWords(body, limit-len(start)) {
		s.printf("%s%s\n", start, l)
	}
}
