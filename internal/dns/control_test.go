package dns

import (
	"bytes"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidity(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	signature := func(begin, end time.Time) record {
		const layout = "20060102150405"
		return record{partData: "SOA 13 2 300 " + end.Format(layout) + " " + begin.Format(layout) + " 1 example.net. AAAA"}
	}
	good := signature(now.Add(-time.Hour), now.AddDate(0, 0, 14))
	for _, tt := range []struct {
		name, want string
		l          []record
	}{
		{"good", "", []record{good, signature(now.Add(-time.Hour), now.AddDate(0, 0, 8))}},
		{"none", "no signatures", nil},
		{"expired", "expired", []record{good, signature(now.AddDate(0, 0, -20), now.AddDate(0, 0, -6))}},
		{"begins later", "from the future", []record{good, signature(now.Add(time.Minute), now.AddDate(0, 0, 14))}},
		{"ends too late", "from the future", []record{signature(now.Add(-time.Hour), now.AddDate(1, 0, 0))}},
		{"damaged", "damaged", []record{{partData: "SOA"}}},
	} {
		until, err := validity(tt.l, now)
		if tt.want == "" && (err != nil || !until.Equal(now.AddDate(0, 0, 8))) || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("%s: %v, %v", tt.name, until, err)
		}
	}
}

// TestHostileControl: a server that somebody has taken over cannot fill the memory of the
// daemon, stop it, or write to terminals.
func TestHostileControl(t *testing.T) {
	endless := bytes.Repeat([]byte{1, partData, 0, 5, 'h', 'e', 'l', 'l', 'o'}, 1000)
	for name, tt := range map[string]struct {
		say  func(c net.Conn)
		want string
	}{
		"endless": {func(c net.Conn) {
			for {
				if _, err := c.Write(endless); err != nil {
					return
				}
			}
		}, "the server ended before its answer"},
		"silent": {func(net.Conn) { time.Sleep(time.Second) }, errSilent.Error()},
		"closed": {func(net.Conn) {}, "the server ended before its answer"},
		"escapes": {func(c net.Conn) {
			_, _ = c.Write([]byte{1, partError, 0, 7, 'b', 'a', 'd', 0x1b, '[', '2', 'J', unitBlock})
		}, "bad [2J"},
	} {
		socket := filepath.Join(t.TempDir(), "s")
		l, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			if c, err := l.Accept(); err == nil {
				_, _ = c.Read(make([]byte, 1000))
				tt.say(c)
				_ = c.Close()
			}
		}()
		if _, err := control(t.Context(), socket, 300*time.Millisecond, record{partCommand: "status"}); err == nil || err.Error() != tt.want {
			t.Errorf("%s: %v", name, err)
		}
		_ = l.Close()
		if _, err := control(t.Context(), socket, 300*time.Millisecond, record{partCommand: "status"}); err != errGone { //nolint:errorlint // it is never wrapped
			t.Errorf("%s, without a server: %v", name, err)
		}
	}
	if s := clean(strings.Repeat("x\n", 1000)); len(s) != maxText+3 {
		t.Errorf("%d characters", len(s))
	}
}

// TestSize: whoever writes contents cannot hide how large they are.
func TestSize(t *testing.T) {
	long := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60)
	const start = "$TTL 300\n@ SOA ns hostmaster 1 3600 600 86400 300\n@ NS ns\n"
	short, err := check("example.net", start+"x RP 1 2\n")
	if err != nil {
		t.Fatal(err)
	}
	n, err := check("example.net", start+"$ORIGIN "+long+".example.net.\nx RP 1 2\n")
	if err != nil || n.bytes < short.bytes+2*len(long) {
		t.Errorf("%d bytes, and %d with a short origin, %v", n.bytes, short.bytes, err)
	}
	// A label with a zero in it is something else than two labels.
	if n, err := check("example.net", start+"a\\000b A 192.0.2.1\na.b A 192.0.2.1\n"); err != nil || n.names != 4 {
		t.Errorf("%d names, %v", n.names, err)
	}
}
