// Package logs collects the messages of the kernel, BIRD and the system in
// memory, where they can be searched and followed.
package logs

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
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

// Used returns how much memory the entries need.
func (b *Buffer) Used() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return int64(b.used)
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

// searchBatch is how many messages are looked at in one go. The buffer is not
// locked meanwhile: a slow pattern must not stop those who write messages.
const searchBatch = 256

// Last returns the newest messages, oldest first, and the position after them
// for Next. If ctx ends, some may be missing.
func (b *Buffer) Last(ctx context.Context, f Filter, limit int) (out []Entry, pos uint64) {
	b.mu.Lock()
	pos = b.next
	b.mu.Unlock()
	for before := pos; len(out) < limit && ctx.Err() == nil; {
		b.mu.Lock()
		end := b.index(before)
		batch := slices.Clone(b.entries[max(end-searchBatch, 0):end])
		b.mu.Unlock()
		if len(batch) == 0 {
			break
		}
		for i := len(batch) - 1; i >= 0 && len(out) < limit; i-- {
			if f.accepts(&batch[i]) {
				out = append(out, batch[i])
			}
		}
		before = batch[0].Seq
	}
	slices.Reverse(out)
	return out, pos
}

// index finds the first message at or after a position.
func (b *Buffer) index(pos uint64) int {
	i, _ := slices.BinarySearchFunc(b.entries, pos, func(e Entry, p uint64) int { return cmp.Compare(e.Seq, p) })
	return i
}

// Next waits for messages at or after a position. lost is the number of
// messages that were overwritten before they could be read.
func (b *Buffer) Next(ctx context.Context, f Filter, pos uint64, limit int) (out []Entry, next, lost uint64, err error) {
	for {
		b.mu.Lock()
		if first := b.next - uint64(len(b.entries)); pos < first {
			lost += first - pos
			pos = first
		}
		start := b.index(pos)
		batch := slices.Clone(b.entries[start:min(start+searchBatch, len(b.entries))])
		changed := b.changed
		b.mu.Unlock()
		for i := range batch {
			if len(out) == limit {
				break
			}
			pos = batch[i].Seq + 1
			if f.accepts(&batch[i]) {
				out = append(out, batch[i])
			}
		}
		if len(out) == limit || len(batch) == 0 && (len(out) > 0 || lost > 0) {
			return out, pos, lost, nil
		}
		if ctx.Err() != nil {
			return nil, pos, 0, ctx.Err()
		}
		if len(batch) > 0 {
			continue // there may be more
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

const maxPattern = 1000 // instructions

// Pattern compiles a search pattern. Case does not matter.
func Pattern(s string) (*regexp.Regexp, error) {
	if s == "" {
		return nil, nil
	}
	// Short patterns can stand for very long ones, such as (.*a.*){900}.
	if p, err := syntax.Parse("(?i)"+s, syntax.Perl); err == nil {
		if prog, err := syntax.Compile(p.Simplify()); err == nil && len(prog.Inst) > maxPattern {
			return nil, fmt.Errorf("%w: it is too complicated", ErrPattern)
		}
	}
	re, err := regexp.Compile("(?i)" + s)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPattern, err)
	}
	return re, nil
}
