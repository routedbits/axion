package logs

import (
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/routedbits/axion/test/fuzz"
)

// Other programs write what strangers have sent them.
func FuzzSyslog(f *testing.F) {
	f.Add("<29>Jan  2 15:04:05 bird: bgp1: Received: \x1b[2J")
	f.Add("\xff\u009b31m")
	f.Fuzz(func(t *testing.T, in string) {
		fuzz.Limit(t)
		e := parseSyslog(in, time.Time{})
		for _, s := range []string{e.Message, e.Source} {
			for _, r := range s {
				if unicode.IsControl(r) {
					t.Fatalf("%q controls the terminal", s)
				}
			}
			if !utf8.ValidString(s) {
				t.Fatalf("%q is not text", s)
			}
		}
		if e.Level < 0 || e.Level > Debug {
			t.Fatalf("level %d", e.Level)
		}
	})
}
