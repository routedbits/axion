package cli

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

// viewer shows text on a screen of its own, to move through it and search it.
type viewer struct {
	s      *Shell
	title  string
	lines  []string
	at     int    // first line on the screen
	shift  int    // first column
	query  string // last search
	hit    int    // line that it has found, not always the first on the screen
	found  bool   // there is one, and the user has not moved since
	typing bool   // a search
	note   string // about the last search
}

// keyReader puts together the bytes of keys such as arrows.
type keyReader struct{ escape string }

const (
	keyUp, keyDown, keyRight, keyLeft = "\x1b[A", "\x1b[B", "\x1b[C", "\x1b[D"
	keyPageUp, keyPageDown            = "\x1b[5~", "\x1b[6~"
	keyHome, keyEnd                   = "\x1b[H", "\x1b[F"
)

// next returns a key, or nothing if more bytes belong to it.
func (k *keyReader) next(b byte) string {
	if k.escape == "" && b != 0x1b {
		return string(rune(b))
	}
	if k.escape == "\x1b" && b != '[' && b != 'O' {
		k.escape = ""
		return k.next(b) // the key Esc itself, which means nothing here
	}
	k.escape += string(rune(b))
	if len(k.escape) < 3 || b >= '0' && b <= '?' {
		return "" // arrows are three bytes, page keys four
	}
	key := strings.Replace(k.escape, "\x1bO", "\x1b[", 1) // some terminals say it like this
	k.escape = ""
	switch key {
	case "\x1b[1~", "\x1b[7~": // such as the console of the machine
		return keyHome
	case "\x1b[4~", "\x1b[8~":
		return keyEnd
	}
	return key
}

// run lets the user move until they have seen enough. first is a key that was
// pressed already.
func (v *viewer) run(ctx context.Context, first string) {
	pressed, done := v.s.screen.keys.watch()
	defer done()
	// Another screen leaves the history of the terminal alone.
	_, _ = io.WriteString(v.s.screen, "\x1b[?1049h\x1b[?25l")
	defer func() { _, _ = io.WriteString(v.s.screen, "\x1b[?25h\x1b[?1049l") }()
	v.key(first)
	var keys keyReader
	for {
		v.draw()
		select {
		case <-ctx.Done():
			return // Ctrl-C
		case b, more := <-pressed:
			switch {
			case !more:
				return
			case v.typing:
				v.search(b)
			case !v.key(keys.next(b)):
				return
			}
		}
	}
}

func (v *viewer) body() int {
	_, h := size(v.s.screen)
	return max(1, h-1)
}

func (v *viewer) draw() {
	columns, _ := size(v.s.screen)
	v.at = max(0, min(v.at, len(v.lines)-v.body()))
	end := min(v.at+v.body(), len(v.lines))
	var b strings.Builder
	for _, l := range v.lines[v.at:end] {
		b.WriteString(window(v.mark(l), v.shift, columns) + "\n")
	}
	status := fmt.Sprintf(" %s  |  %d%%  |  q quit  arrows, space/b move  g/G start/end  / search ", v.title, end*100/max(1, len(v.lines)))
	switch {
	case v.typing:
		status = " Search: " + v.query + "_"
	case v.note != "":
		status = " " + v.note + " "
	case v.query != "":
		status = fmt.Sprintf(" %q  |  %d%%  |  n next  N previous  / search  q quit ", v.query, end*100/max(1, len(v.lines)))
	}
	_, _ = io.WriteString(v.s.screen, v.s.frame(b.String(), status))
}

// key does what a key asks for, and returns false if that is to end.
func (v *viewer) key(key string) bool {
	if key != "" {
		v.note = ""
	}
	if key != "" && key != "n" && key != "N" {
		v.found = false
	}
	columns, _ := size(v.s.screen)
	switch key {
	case "q", "Q":
		return false
	case " ", "f", keyPageDown:
		v.at += max(1, v.body()-1)
	case "b", keyPageUp:
		v.at -= max(1, v.body()-1)
	case "j", "\r", "\n", keyDown:
		v.at++
	case "k", keyUp:
		v.at--
	case keyRight:
		longest := 0
		for _, l := range v.lines {
			longest = max(longest, width(l))
		}
		v.shift = max(0, min(v.shift+columns/2, longest-columns))
	case keyLeft:
		v.shift = max(0, v.shift-columns/2)
	case "g", keyHome:
		v.at = 0
	case "G", keyEnd:
		v.at = len(v.lines)
	case "/":
		v.typing, v.query = true, ""
	case "n":
		v.find(1)
	case "N":
		v.find(-1)
	}
	return true
}

// search takes what the user types after "/".
func (v *viewer) search(b byte) {
	switch {
	case b == '\r' || b == '\n':
		v.typing = false
		v.hit, v.found = v.at-1, true // the first line on the screen counts
		v.find(1)
	case b == 0x1b:
		v.typing, v.query = false, ""
	case b == 0x7f || b == 0x08:
		_, n := utf8.DecodeLastRuneInString(v.query)
		v.query = v.query[:len(v.query)-n]
	case b >= ' ':
		v.query += string([]byte{b})
	}
}

// find goes to the next line with the text of the search, or the one before.
func (v *viewer) find(step int) {
	if v.query == "" {
		return
	}
	from := v.at
	if v.found {
		from = v.hit
	}
	for i := from + step; i >= 0 && i < len(v.lines); i += step {
		if contains(plain(v.lines[i]), v.query) {
			v.at, v.hit, v.found = i, i, true
			return
		}
	}
	where := "below"
	if step < 0 {
		where = "above"
	}
	v.note = fmt.Sprintf("No more %q %s", v.query, where)
}

// mark highlights what was searched for.
func (v *viewer) mark(line string) string {
	if v.typing || v.query == "" || !contains(plain(line), v.query) {
		return line
	}
	return regexp.MustCompile("(?i)"+regexp.QuoteMeta(strings.ToValidUTF8(v.query, "\uFFFD"))).ReplaceAllStringFunc(plain(line), func(m string) string { return v.s.paint(reverse, m) })
}

var color = regexp.MustCompile("\x1b\\[[0-9;]*m")

// plain returns a text without colors.
func plain(text string) string { return color.ReplaceAllString(text, "") }
