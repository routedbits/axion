package image

import (
	"bytes"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/routedbits/axion/test/fuzz"
)

// Nothing but what was signed is accepted, and nothing makes the parser fail
// or ask for much memory.
func FuzzManifest(f *testing.F) {
	pub, priv, err := ed25519.GenerateKey(bytes.NewReader(make([]byte, 64)))
	if err != nil {
		f.Fatal(err)
	}
	var b bytes.Buffer
	if err := WriteBundle(&b, squash(4096, 1), "1.0", time.Unix(0, 0), priv); err != nil {
		f.Fatal(err)
	}
	signed := b.Bytes()
	f.Add(signed)
	f.Add(signed[:4100])
	f.Fuzz(func(t *testing.T, in []byte) {
		fuzz.Limit(t)
		if m, err := Verify(bytes.NewReader(in), Keys{pub}); err == nil && !bytes.HasPrefix(in, signed) {
			t.Fatalf("accepted %+v", m)
		}
	})
}
