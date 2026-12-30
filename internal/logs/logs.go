// Package logs collects the messages of the kernel, BIRD and the system in
// memory, where they can be searched and followed.
package logs

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Level is the severity of a message. Lower values are more severe, as in
// syslog.
type Level int

// Levels.
const (
	Emergency Level = iota
	Alert
	Critical
	Error
	Warning
	Notice
	Info
	Debug
)

// LevelNames are the names of the levels, most severe first.
var LevelNames = []string{"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"}

func (l Level) String() string { return LevelNames[min(max(l, 0), Debug)] }

// MarshalText implements encoding.TextMarshaler.
func (l Level) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (l *Level) UnmarshalText(b []byte) error {
	i := slices.Index(LevelNames, string(b))
	if i < 0 {
		return fmt.Errorf("%q is not a level, use one of: %s", b, strings.Join(LevelNames, ", "))
	}
	*l = Level(i)
	return nil
}

// Sources that always exist. Other programs appear under their own name.
const (
	Kernel   = "kernel"
	Firewall = "firewall" // packets logged by filter terms
	Bird     = "bird"
	Axion    = "axion"
)

// Entry is one message.
type Entry struct {
	Seq     uint64    `json:"seq"`
	Time    time.Time `json:"time"`
	Level   Level     `json:"level"`
	Source  string    `json:"source"`
	Message string    `json:"message"`
}

const (
	// DefaultSize is the default for the size of a Buffer in bytes.
	DefaultSize = 1 << 20
	maxMessage  = 2048
	overhead    = 96 // memory of an entry besides its message
)

func (e *Entry) size() int { return overhead + len(e.Message) }

// Buffer keeps the newest messages. Their sequence numbers have no gaps.
type Buffer struct {
	mu      sync.Mutex
	max     int
	used    int
	entries []Entry
	next    uint64
	counts  map[Key]uint64
	changed chan struct{} // closed when something is added
}

// Key identifies a counter.
type Key struct {
	Source string
	Level  Level
}

// NewBuffer returns an empty buffer.
func NewBuffer(size int) *Buffer {
	return &Buffer{max: size, next: 1, counts: map[Key]uint64{}, changed: make(chan struct{})}
}

// Resize changes the size, forgetting old messages if necessary.
func (b *Buffer) Resize(size int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.max = size
	b.trim()
}

func (b *Buffer) trim() {
	n := 0
	for ; b.used > b.max && n < len(b.entries); n++ {
		b.used -= b.entries[n].size()
	}
	clear(b.entries[:n]) // the messages can be freed right away
	b.entries = b.entries[n:]
}

// Append adds a message. It gets the next sequence number.
func (b *Buffer) Append(e Entry) {
	if len(e.Message) > maxMessage {
		e.Message = strings.ToValidUTF8(e.Message[:maxMessage], "") + "..."
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	e.Seq = b.next
	b.next++
	b.counts[Key{e.Source, e.Level}]++
	b.entries = append(b.entries, e)
	b.used += e.size()
	b.trim()
	close(b.changed)
	b.changed = make(chan struct{})
}

// Counts returns how many messages were ever added.
func (b *Buffer) Counts() map[Key]uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[Key]uint64, len(b.counts))
	for k, v := range b.counts {
		out[k] = v
	}
	return out
}

// Filter selects messages.
type Filter struct {
	Sources []string // empty for all
	Level   Level    // and more severe ones
	Match   *regexp.Regexp
	Since   time.Time
}

// All selects everything.
var All = Filter{Level: Debug}

func (f *Filter) accepts(e *Entry) bool {
	return e.Level <= f.Level && !e.Time.Before(f.Since) &&
		(len(f.Sources) == 0 || slices.Contains(f.Sources, e.Source)) &&
		(f.Match == nil || f.Match.MatchString(e.Message))
}

// Last returns the newest messages, oldest first, and the position after them
// for Next.
func (b *Buffer) Last(f Filter, limit int) (out []Entry, pos uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := len(b.entries) - 1; i >= 0 && len(out) < limit; i-- {
		if f.accepts(&b.entries[i]) {
			out = append(out, b.entries[i])
		}
	}
	slices.Reverse(out)
	return out, b.next
}

// Next waits for messages at or after a position. lost is the number of
// messages that were overwritten before they could be read.
func (b *Buffer) Next(ctx context.Context, f Filter, pos uint64, limit int) (out []Entry, next, lost uint64, err error) {
	for {
		b.mu.Lock()
		first := b.next - uint64(len(b.entries))
		if pos < first {
			lost += first - pos
			pos = first
		}
		start, _ := slices.BinarySearchFunc(b.entries, pos, func(e Entry, p uint64) int { return cmp.Compare(e.Seq, p) })
		for _, e := range b.entries[start:] {
			if len(out) == limit {
				break
			}
			pos = e.Seq + 1
			if f.accepts(&e) {
				out = append(out, e)
			}
		}
		changed := b.changed
		b.mu.Unlock()
		if len(out) > 0 || lost > 0 {
			return out, pos, lost, nil
		}
		select {
		case <-ctx.Done():
			return nil, pos, 0, ctx.Err()
		case <-changed:
		}
	}
}

// ErrPattern is returned for unusable search patterns.
var ErrPattern = errors.New("invalid pattern")

// Pattern compiles a search pattern. Case does not matter.
func Pattern(s string) (*regexp.Regexp, error) {
	if s == "" {
		return nil, nil
	}
	re, err := regexp.Compile("(?i)" + s)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPattern, err)
	}
	return re, nil
}
