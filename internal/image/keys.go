package image

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"slices"
	"strings"
)

// Keys are those that may sign system images, each of them alone. A second one
// makes it possible to replace the first with an upgrade, even if it is lost.
type Keys []ed25519.PublicKey

// ReadKeys reads a file with a key in each line. What follows it in the line,
// and lines that begin with #, are comments.
func ReadKeys(file string) (Keys, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var out Keys
	for i, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		k, err := base64.StdEncoding.DecodeString(f[0])
		if err != nil || len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%s, line %d: not an Ed25519 public key", file, i+1)
		}
		out = append(out, k)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no key", file)
	}
	return out, nil
}

func (k Keys) verify(message, signature []byte) bool {
	return slices.ContainsFunc(k, func(p ed25519.PublicKey) bool { return ed25519.Verify(p, message, signature) })
}
