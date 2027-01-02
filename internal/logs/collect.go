package logs

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// ListenSyslog receives what programs send to the local syslog socket until
// ctx ends.
func ListenSyslog(ctx context.Context, socket string, b *Buffer) error {
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: socket, Net: "unixgram"})
	if err != nil {
		return err
	}
	if err := os.Chmod(socket, 0o666); err != nil { //nolint:gosec // programs without privileges log as well
		return errors.Join(err, conn.Close())
	}
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	defer func() { _ = conn.Close() }()
	buf := make([]byte, 8192)
	for {
		n, err := conn.Read(buf)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err // whoever started it does so again, with pauses
		}
		if n > 0 {
			b.Append(parseSyslog(string(buf[:n]), time.Now()))
		}
	}
}

// <priority>Mmm dd hh:mm:ss program[pid]: message
var syslogLine = regexp.MustCompile(`(?s)^(?:<(\d{1,3})>)?(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d )?(?:([\w./-]{1,32})(?:\[\d+\])?: )?(.*)$`)

func parseSyslog(s string, now time.Time) Entry {
	m := syslogLine.FindStringSubmatch(strings.TrimRight(s, "\n\x00")) // always matches
	e := Entry{Time: now, Level: Notice, Source: "system", Message: clean(m[3])}
	if p, err := strconv.Atoi(m[1]); err == nil {
		e.Level = Level(p & 7)
	}
	if m[2] != "" {
		e.Source = m[2]
	}
	return e
}

// clean keeps messages from controlling the terminal they are shown on. Some
// contain text that was sent by others, such as BGP shutdown messages.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r >= 0x7f && r < 0xa0 {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

// ReadKernel reads kernel messages until ctx ends, beginning with the oldest that
// the kernel has, or only new ones.
func ReadKernel(ctx context.Context, file string, onlyNew bool, b *Buffer) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	var up unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &up); err != nil {
		return errors.Join(err, f.Close())
	}
	booted := time.Now().Add(-time.Duration(up.Nano()))
	defer context.AfterFunc(ctx, func() { _ = f.Close() })()
	defer func() { _ = f.Close() }()
	if onlyNew {
		if _, err := f.Seek(0, io.SeekEnd); err != nil {
			return err
		}
	}
	if err := readKernel(f, booted, b); ctx.Err() == nil {
		return err
	}
	return nil
}

func readKernel(r io.Reader, booted time.Time, b *Buffer) error {
	buf := make([]byte, 8192) // each read returns one record
	for {
		n, err := r.Read(buf)
		if errors.Is(err, unix.EPIPE) {
			continue // records were overwritten, reading goes on after them
		}
		if err != nil {
			return err
		}
		if e, ok := parseKernel(string(buf[:n]), booted); ok {
			b.Append(e)
		}
	}
}

// FirewallPrefix starts the messages of filter terms that log.
const FirewallPrefix = "axion "

// priority,sequence,microseconds,flags[,...];message, then lines with details
func parseKernel(s string, booted time.Time) (Entry, bool) {
	head, message, ok := strings.Cut(s, ";")
	f := strings.Split(head, ",")
	if !ok || len(f) < 3 {
		return Entry{}, false
	}
	priority, err1 := strconv.Atoi(f[0])
	usec, err2 := strconv.ParseInt(f[2], 10, 64)
	if err1 != nil || err2 != nil {
		return Entry{}, false
	}
	message, _, _ = strings.Cut(message, "\n")
	e := Entry{Time: booted.Add(time.Duration(usec) * time.Microsecond), Level: Level(priority & 7), Source: Kernel, Message: clean(message)}
	if rest, ok := strings.CutPrefix(e.Message, FirewallPrefix); ok {
		e.Source, e.Message = Firewall, rest
	}
	return e, true
}

// Handler lets the daemon log into a buffer and, if not nil, to a console.
func Handler(b *Buffer, console io.Writer) slog.Handler { return &handler{buffer: b, console: console} }

type handler struct {
	buffer  *Buffer
	console io.Writer
	attrs   string
	group   string
}

func (*handler) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelInfo }

func (h *handler) Handle(_ context.Context, r slog.Record) error {
	level := Info
	switch {
	case r.Level >= slog.LevelError:
		level = Error
	case r.Level >= slog.LevelWarn:
		level = Warning
	}
	var s strings.Builder
	s.WriteString(r.Message)
	s.WriteString(h.attrs)
	r.Attrs(func(a slog.Attr) bool { h.write(&s, a); return true })
	e := Entry{Time: r.Time, Level: level, Source: Axion, Message: clean(s.String())}
	h.buffer.Append(e)
	if h.console != nil {
		_, err := io.WriteString(h.console, e.Time.UTC().Format(time.RFC3339)+" "+level.String()+" "+e.Message+"\n")
		return err
	}
	return nil
}

func (h *handler) write(s *strings.Builder, a slog.Attr) {
	v := a.Value.Resolve().String()
	if v == "" || strings.ContainsAny(v, " \"=") {
		v = strconv.Quote(v)
	}
	s.WriteString(" " + h.group + a.Key + "=" + v)
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	var s strings.Builder
	for _, a := range attrs {
		h.write(&s, a)
	}
	n := *h
	n.attrs += s.String()
	return &n
}

func (h *handler) WithGroup(name string) slog.Handler {
	n := *h
	n.group += name + "."
	return &n
}
