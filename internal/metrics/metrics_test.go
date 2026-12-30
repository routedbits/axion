package metrics

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func example() *Set {
	s := &Set{}
	s.Add("axion_up", Gauge, "Whether it is up.", 1)
	s.Add("axion_bytes_total", Counter, "Bytes.", 1.5e10, "interface", "eth0", "description", "")
	s.Add("axion_bytes_total", Counter, "Bytes.", 2, "interface", `a"b\`)
	return s
}

func TestWriteText(t *testing.T) {
	var b bytes.Buffer
	if err := example().WriteText(&b); err != nil {
		t.Fatal(err)
	}
	want := `# HELP axion_up Whether it is up.
# TYPE axion_up gauge
axion_up 1
# HELP axion_bytes_total Bytes.
# TYPE axion_bytes_total counter
axion_bytes_total{interface="eth0"} 1.5e+10
axion_bytes_total{interface="a\"b\\"} 2
`
	if b.String() != want {
		t.Errorf("got\n%s", b.String())
	}
	if example().WriteText(broken{}) == nil {
		t.Error("error lost")
	}
}

type broken struct{}

func (broken) Write([]byte) (int, error) { return 0, errors.New("gone") }

func TestRemoteWrite(t *testing.T) {
	s := &Set{}
	s.Add("m", Gauge, "", 1, "z", "1", "job", "own")
	got := s.RemoteWrite(time.UnixMilli(300), []Label{{"job", "axion"}, {"host", "r1"}})
	// Worked out by hand from the protocol definition.
	label := func(k, v string) string {
		return "\x0a" + string(rune(4+len(k)+len(v))) + "\x0a" + string(rune(len(k))) + k + "\x12" + string(rune(len(v))) + v
	}
	series := label("__name__", "m") + label("host", "r1") + label("job", "own") + label("z", "1") +
		"\x12\x0c" + "\x09\x00\x00\x00\x00\x00\x00\xf0\x3f" + "\x10\xac\x02"
	want := "\x0a" + string(rune(len(series))) + series
	if string(got) != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
