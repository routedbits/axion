package logs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"log/syslog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func messages(l []Entry) string {
	var s []string
	for _, e := range l {
		s = append(s, e.Message)
	}
	return strings.Join(s, " ")
}

func add(b *Buffer, source string, l Level, messages ...string) {
	for i, m := range messages {
		b.Append(Entry{Time: time.Unix(int64(i), 0), Source: source, Level: l, Message: m})
	}
}

func TestSearch(t *testing.T) {
	b := NewBuffer(DefaultSize)
	add(b, Kernel, Warning, "Oops", "eth0 up")
	add(b, Bird, Info, "session up", "session down", "more")
	pattern := func(s string) Filter {
		re, err := Pattern(s)
		if err != nil {
			t.Fatal(err)
		}
		return Filter{Level: Debug, Match: re}
	}
	tests := map[string]struct {
		f     Filter
		limit int
		want  string
	}{
		"all":       {All, 99, "Oops eth0 up session up session down more"},
		"newest":    {All, 2, "session down more"},
		"severe":    {Filter{Level: Warning}, 99, "Oops eth0 up"},
		"source":    {Filter{Level: Debug, Sources: []string{Bird, "x"}}, 1, "more"},
		"any case":  {pattern("OOPS|MORE"), 99, "Oops more"},
		"since":     {Filter{Level: Debug, Since: time.Unix(1, 0)}, 99, "eth0 up session down more"},
		"no result": {pattern("^up"), 99, ""},
	}
	for name, tt := range tests {
		if got, _ := b.Last(t.Context(), tt.f, tt.limit); messages(got) != tt.want {
			t.Errorf("%s: %q, want %q", name, messages(got), tt.want)
		}
	}
	if _, err := Pattern("("); !errors.Is(err, ErrPattern) {
		t.Errorf("err = %v", err)
	}
	if n := b.Counts()[Key{Bird, Info}]; n != 3 {
		t.Errorf("counted %d", n)
	}
}

func TestFollow(t *testing.T) {
	b := NewBuffer(DefaultSize)
	add(b, Axion, Info, "old")
	_, pos := b.Last(t.Context(), All, 1)
	warnings := Filter{Level: Warning}
	go func() {
		add(b, Axion, Info, "ignored")
		add(b, Axion, Error, "new")
	}()
	got, pos, lost, err := b.Next(context.Background(), warnings, pos, 10)
	if err != nil || messages(got) != "new" || lost != 0 {
		t.Fatalf("%v, lost %d, %v", got, lost, err)
	}
	add(b, Axion, Error, "1", "2", "3")
	got, pos, _, _ = b.Next(context.Background(), warnings, pos, 2)
	rest, pos, _, _ := b.Next(context.Background(), warnings, pos, 2)
	if messages(got) != "1 2" || messages(rest) != "3" {
		t.Errorf("%v, then %v", got, rest)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, err := b.Next(ctx, warnings, pos, 1); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

func TestSizeIsLimited(t *testing.T) {
	b := NewBuffer(3 * (overhead + 1))
	add(b, Axion, Info, "1", "2", "3", "4", "5")
	got, _ := b.Last(t.Context(), All, 99)
	if messages(got) != "3 4 5" || got[0].Seq != 3 {
		t.Errorf("kept %v", got)
	}
	got, next, lost, _ := b.Next(context.Background(), All, 1, 99)
	if messages(got) != "3 4 5" || lost != 2 || next != 6 {
		t.Errorf("%v, next %d, lost %d", got, next, lost)
	}
	b.Resize(overhead + 1)
	if got, _ := b.Last(t.Context(), All, 99); messages(got) != "5" {
		t.Errorf("after resize %v", got)
	}
	b.Resize(DefaultSize)
	add(b, Axion, Info, strings.Repeat("ä", maxMessage))
	if got, _ := b.Last(t.Context(), All, 1); len(got[0].Message) > maxMessage+3 || !strings.HasSuffix(got[0].Message, "ä...") {
		t.Error("long message not cut")
	}
}

func TestLevelText(t *testing.T) {
	b, err := json.Marshal(Entry{Level: Warning})
	if err != nil || !strings.Contains(string(b), `"level":"warning"`) {
		t.Errorf("%s, %v", b, err)
	}
	var e Entry
	if err := json.Unmarshal(b, &e); err != nil || e.Level != Warning {
		t.Errorf("%v, %v", e.Level, err)
	}
	if json.Unmarshal([]byte(`{"level":"loud"}`), &e) == nil {
		t.Error("unknown level accepted")
	}
}

func TestParseSyslog(t *testing.T) {
	for in, want := range map[string]Entry{
		"<29>Dec 30 01:12:31 bird: Started\n":     {Level: Notice, Source: "bird", Message: "Started"},
		"<30>Jan  1 00:00:00 init[1]: tty: ready": {Level: Info, Source: "init", Message: "tty: ready"},
		"<11>no program\x1b[31m\nsecond line\x00": {Level: Error, Source: "system", Message: "no program [31m second line"},
		"nothing at all":                          {Level: Notice, Source: "system", Message: "nothing at all"},
		"<999999>bird: \xff":                      {Level: Notice, Source: "system", Message: "<999999>bird: ?"},
	} {
		if got := parseSyslog(in, time.Time{}); got != want {
			t.Errorf("%q: %+v, want %+v", in, got, want)
		}
	}
}

func TestListenSyslog(t *testing.T) {
	b := NewBuffer(DefaultSize)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	socket := filepath.Join(t.TempDir(), "log")
	if err := os.WriteFile(socket, nil, 0o600); err != nil { // as if there was an old one
		t.Fatal(err)
	}
	ended := make(chan error)
	go func() { ended <- ListenSyslog(ctx, socket, b) }()
	defer func() {
		cancel()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	}()
	var w *syslog.Writer
	err := errors.New("not tried")
	for i := 0; err != nil; i++ {
		if w, err = syslog.Dial("unixgram", socket, syslog.LOG_DAEMON|syslog.LOG_CRIT, "bird"); i > 500 {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, _ = io.WriteString(w, "hello")
	got, _, _, err := b.Next(ctx, All, 1, 1)
	if err != nil || got[0].Message != "hello" || got[0].Level != Critical || got[0].Source != "bird" {
		t.Errorf("%+v, %v", got, err)
	}
	if ListenSyslog(ctx, "/nonexistent/log", b) == nil {
		t.Error("error lost")
	}
}

// records returns one record per read, like /dev/kmsg.
type records []any

func (r *records) Read(p []byte) (int, error) {
	if len(*r) == 0 {
		return 0, io.EOF
	}
	x := (*r)[0]
	*r = (*r)[1:]
	if err, ok := x.(error); ok {
		return 0, err
	}
	return copy(p, x.(string)), nil
}

func TestReadKernel(t *testing.T) {
	b := NewBuffer(DefaultSize)
	boot := time.Unix(1000, 0)
	_ = readKernel(&records{
		"6,339,5140900,-;NET: Registered\n SUBSYSTEM=net\n",
		&os.PathError{Err: unix.EPIPE},
		"garbage", "x,1,2;y", "1,2;z",
		"4,340,6000000,-,caller=T1;axion IN/drop: IN=eth0 SRC=192.0.2.1\n",
	}, boot, b)
	got, _ := b.Last(t.Context(), All, 99)
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	if e := got[0]; e.Source != Kernel || e.Level != Info || e.Message != "NET: Registered" || !e.Time.Equal(boot.Add(5140900*time.Microsecond)) {
		t.Errorf("%+v", e)
	}
	if e := got[1]; e.Source != Firewall || e.Level != Warning || e.Message != "IN/drop: IN=eth0 SRC=192.0.2.1" {
		t.Errorf("%+v", e)
	}
	if ReadKernel(context.Background(), "/nonexistent", false, b) == nil {
		t.Error("error lost")
	}
}

func TestHandler(t *testing.T) {
	b := NewBuffer(DefaultSize)
	var console strings.Builder
	log := slog.New(Handler(b, &console))
	log.Debug("hidden")
	log.With("user", "jo").WithGroup("g").Warn("login", "error", fmt.Errorf("a b"), "n", 1)
	log.Error("bad")
	log.Info("good")
	got, _ := b.Last(t.Context(), All, 99)
	want := []Entry{{Level: Warning, Message: `login user=jo g.error="a b" g.n=1`}, {Level: Error, Message: "bad"}, {Level: Info, Message: "good"}}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i, w := range want {
		if got[i].Level != w.Level || got[i].Message != w.Message || got[i].Source != Axion {
			t.Errorf("%+v, want %+v", got[i], w)
		}
	}
	if !strings.Contains(console.String(), " error bad\n") {
		t.Errorf("console: %s", console.String())
	}
}
