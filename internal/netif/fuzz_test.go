package netif

import (
	"testing"

	"github.com/routedbits/axion/test/fuzz"
)

// Transceivers come from many manufacturers.
func FuzzModule(f *testing.F) {
	f.Add(uint32(layout8472), make([]byte, 512))
	f.Add(uint32(layout8636), make([]byte, 640))
	f.Fuzz(func(t *testing.T, layout uint32, m []byte) {
		fuzz.Limit(t)
		_, _ = decodeModule(layout, m)
	})
}
