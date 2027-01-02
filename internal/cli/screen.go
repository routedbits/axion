package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/routedbits/axion/internal/client"
)

// Colors.
const (
	bold    = "1"
	dim     = "2"
	reverse = "7"
	red     = "31"
	green   = "32"
	yellow  = "33"
	blue    = "34"
	cyan    = "36"
)

// paint colors text if the output is a terminal.
func (s *Shell) paint(color, text string) string {
	if s.screen == nil || s.plain || text == "" {
		return text
	}
	return "\x1b[" + color + "m" + text + "\x1b[0m"
}

// width counts the columns of a text, without escape sequences.
func width(text string) int {
	n := 0
	for {
		i := strings.IndexByte(text, 0x1b)
		if i < 0 {
			return n + characters(text)
		}
		n += characters(text[:i])
		end := strings.IndexByte(text[i:], 'm')
		if end < 0 {
			return n
		}
		text = text[i+end+1:]
	}
}

func characters(text string) (n int) {
	for _, r := range text {
		n += columnsOf(r)
	}
	return n
}

// wideBlocks are the main blocks of characters that take two columns: those of East Asia, and
// pictures.
var wideBlocks = [][2]rune{{0x1100, 0x115f}, {0x2e80, 0x303e}, {0x3041, 0xa4cf}, {0xa960, 0xa97f}, {0xac00, 0xd7a3}, {0xf900, 0xfaff}, {0xfe30, 0xfe6f},
	{0xff00, 0xff60}, {0xffe0, 0xffe6}, {0x1f300, 0x1f64f}, {0x1f680, 0x1f6ff}, {0x1f900, 0x1f9ff}, {0x20000, 0x3fffd}}

// columnsOf returns how many columns a terminal needs for a character.
func columnsOf(r rune) int {
	switch {
	case r < 0x300:
		return 1
	case unicode.In(r, unicode.Mn, unicode.Me), r >= 0x200b && r <= 0x200f: // they go with the one before
		return 0
	}
	for _, block := range wideBlocks {
		if r >= block[0] && r <= block[1] {
			return 2
		}
	}
	return 1
}

// clip cuts a line to a number of columns and keeps its colors.
func clip(line string, columns int) string { return window(line, 0, columns) }

// window cuts out some columns of a line and keeps its colors.
func window(line string, first, columns int) string {
	if first == 0 && width(line) <= columns {
		return line
	}
	var b strings.Builder
	n, escape, full := -first, false, columns <= 0
	for _, r := range line {
		w := columnsOf(r)
		switch {
		case r == 0x1b:
			escape = true
		case escape:
			escape = r != 'm'
		case n < 0:
			if n += w; n > 0 { // half of a wide one
				b.WriteByte(' ')
			}
			continue
		case full || n+w > columns:
			full = true
			continue
		default:
			n += w
		}
		b.WriteRune(r)
	}
	return b.String()
}

func pad(text string, columns int) string {
	return text + strings.Repeat(" ", max(0, columns-width(text)))
}

// amounts are numbers that were written for people.
type amounts string

const barGlyphs = "▏▎▍▌▋▊▉█"

// bar draws a horizontal bar that is filled to a share from 0 to 1.
func (s *Shell) bar(share float64, columns int) string {
	if columns <= 0 {
		return ""
	}
	share = min(max(share, 0), 1)
	color := green
	switch {
	case share >= 0.9:
		color = red
	case share >= 0.7:
		color = yellow
	}
	eighths := int(share*float64(columns)*8 + 0.5)
	if share > 0 && eighths == 0 {
		eighths = 1
	}
	full := strings.Repeat("█", eighths/8)
	if r := eighths % 8; r > 0 {
		full += string([]rune(barGlyphs)[r-1])
	}
	return s.paint(color, full) + s.paint(dim, strings.Repeat("·", columns-utf8.RuneCountInString(full)))
}

// sparkline draws the last values, scaled to the highest of them. Negative ones are
// packets that were lost.
func sparkline(values []float64, columns int) string {
	if len(values) > columns {
		values = values[len(values)-columns:]
	}
	top := 0.0
	for _, v := range values {
		top = max(top, v)
	}
	glyphs := []rune("▁▂▃▄▅▆▇█")
	out := []rune(strings.Repeat(" ", columns-len(values)))
	for _, v := range values {
		if v < 0 {
			out = append(out, '×')
			continue
		}
		i := 0
		if top > 0 {
			i = min(int(v/top*float64(len(glyphs))), len(glyphs)-1)
		}
		out = append(out, glyphs[i])
	}
	return string(out)
}

// screen is a terminal that can show something that changes.
type screen struct {
	Terminal
	keys *keys
}

const (
	minInterval = 500 * time.Millisecond
	maxInterval = time.Minute
)

// live redraws a display until the user leaves it. draw prints a frame to
// s.Out. key handles further keys and may be nil.
func (s *Shell) live(ctx context.Context, interval time.Duration, draw func(ctx context.Context) error, key func(b byte)) error {
	if s.once {
		return draw(ctx)
	}
	if s.screen == nil {
		return errors.New("this needs a terminal")
	}
	pressed, done := s.screen.keys.watch()
	defer done()
	out := s.Out
	defer func() { s.Out = out }()
	// Another screen leaves the history of the terminal alone.
	_, _ = io.WriteString(s.screen, "\x1b[?1049h\x1b[?25l")
	defer func() { _, _ = io.WriteString(s.screen, "\x1b[?25h\x1b[?1049l") }()

	paused, last := false, ""
	frame := func(fetch bool) error {
		if fetch || last == "" {
			var b strings.Builder
			s.Out = &b
			err := draw(ctx)
			if ctx.Err() != nil {
				return nil
			}
			if client.IsUnauthorized(err) {
				return err
			}
			if err != nil { // the daemon may be restarting, keep trying
				fmt.Fprintf(&b, "\n%s\n", s.paint(red, "error: "+err.Error()))
			}
			last = b.String()
		}
		state := fmt.Sprintf("every %s", interval)
		if paused {
			state = "PAUSED"
		}
		_, _ = io.WriteString(s.screen, s.frame(last, fmt.Sprintf(" %s  |  %s  |  q quit  space pause  +/- speed ", time.Now().Format(time.TimeOnly), state)))
		return nil
	}
	if err := frame(true); err != nil {
		return err
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	escape := 0
	for {
		fetch := false
		select {
		case <-ctx.Done():
			return nil // Ctrl-C is the normal way to leave
		case <-t.C:
			if paused || len(pressed) > 0 { // keys first, if requests take longer than the interval
				continue
			}
			fetch = true
		case b, more := <-pressed:
			switch {
			case !more:
				return nil
			case b == 0x1b: // arrow keys and the like are three bytes
				escape = 2
				continue
			case escape > 0:
				escape--
				continue
			case b == 'q' || b == 'Q':
				return nil
			case b == ' ':
				paused = !paused
			case b == '+':
				interval = max(interval/2, minInterval)
				t.Reset(interval)
			case b == '-':
				interval = min(interval*2, maxInterval)
				t.Reset(interval)
			case key != nil:
				key(b)
				fetch = true
			}
		}
		if err := frame(fetch); err != nil {
			return err
		}
	}
}

// frame fits text to the screen and adds a status line.
func (s *Shell) frame(text, status string) string {
	columns, lines := size(s.screen)
	status = cmp.Or(s.screen.keys.warning(), status)
	var b strings.Builder
	b.WriteString("\x1b[H")
	n := 0
	for l := range strings.Lines(text) {
		if n++; n == lines {
			break
		}
		b.WriteString(clip(strings.TrimRight(l, "\n"), columns) + "\x1b[K\r\n")
	}
	b.WriteString("\x1b[J")
	fmt.Fprintf(&b, "\x1b[%d;1H%s", lines, s.paint(reverse, pad(clip(status, columns), columns)))
	return b.String()
}
