package probe

import (
	"testing"

	"github.com/routedbits/axion/test/fuzz"
)

// Anybody can send these packets.
func FuzzAnswer(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 0, 7, 0, 1}, true)
	f.Add([]byte{3, 4, 0, 0, 0, 0, 5, 0xdc, 0x45, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 7, 0, 1}, true)
	f.Add([]byte{129, 0, 0, 0, 0, 7, 0, 1}, false)
	f.Fuzz(func(t *testing.T, b []byte, is4 bool) {
		fuzz.Limit(t)
		if a, ok := parse(b, is4, 7); ok && a.Kind == "" {
			t.Fatalf("%+v", a)
		}
	})
}
