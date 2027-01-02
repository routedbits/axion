package cli

import (
	"fmt"
	"slices"
	"strings"
)

// column is a heading, with what may happen to its column if the terminal is too
// narrow. Headings that are plain text always stay.
type column struct {
	name string
	// rank decides what is left out first: the highest. Columns with 0 stay.
	// Columns of the same rank go together.
	rank int
	// cut is for free text, which may lose its end.
	cut bool
	// long is for a last column that may go beyond the terminal. Only its longest word has to fit.
	long bool
}

func optional(rank int, name string) column { return column{name: name, rank: rank} }

// freeText is a column that is shortened first, and left out if that is not enough.
func freeText(rank int, name string) column { return column{name: name, rank: rank, cut: true} }

// onOneLine is a last column that is neither shortened nor continued.
func onOneLine(name string) column { return column{name: name, long: true} }

const (
	gap     = 2  // between columns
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
			w := width(line[i])
			if g.spec[i].long {
				w = 0
				for _, word := range strings.Fields(line[i]) {
					w = max(w, width(word))
				}
			}
			g.widths[i] = max(g.widths[i], w)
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
			if i == len(g.spec)-1 && !g.spec[i].cut && !g.spec[i].long {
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
