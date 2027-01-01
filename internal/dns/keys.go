package dns

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// Roles of keys.
const (
	CSK = "csk" // signs everything
	KSK = "ksk" // signs the keys
	ZSK = "zsk" // signs everything else
)

// Key signs a zone.
type Key struct {
	Name        string
	Algorithm   string
	Role        string
	Private     string // as ParsePrivate returns it
	PublishOnly bool
}

// Algorithms of keys, with their numbers.
var algorithms = map[string]byte{"rsasha256": 8, "ecdsap256sha256": 13, "ecdsap384sha384": 14, "ed25519": 15}

// Algorithms lists their names, the recommended one first.
func Algorithms() []string {
	return []string{"ecdsap256sha256", "ecdsap384sha384", "ed25519", "rsasha256"}
}

// ParsePrivate reads a private key: PEM, the same without its first and last line, or
// only the number, which files of other servers have behind "PrivateKey:". The result
// is on one line.
func ParsePrivate(s string) (string, error) {
	if strings.Contains(s, "-----BEGIN") {
		b, rest := pem.Decode([]byte(s))
		if b == nil || b.Type != "PRIVATE KEY" || strings.TrimSpace(string(rest)) != "" {
			return "", errors.New("not one private key in the format PKCS #8, which starts with -----BEGIN PRIVATE KEY-----")
		}
		return base64.StdEncoding.EncodeToString(b.Bytes), nil
	}
	s = strings.Join(strings.Fields(s), "")
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) < 32 || len(b) > 4096 {
		return "", errors.New("not a private key in base64")
	}
	return s, nil
}

// signer returns the key if it fits to its algorithm.
func (k Key) signer() (crypto.Signer, error) {
	b, err := base64.StdEncoding.DecodeString(k.Private)
	if err != nil {
		return nil, errors.New("not a private key in base64")
	}
	if p, err := x509.ParsePKCS8PrivateKey(b); err == nil {
		switch p := p.(type) {
		case *ecdsa.PrivateKey:
			if k.Algorithm == "ecdsap256sha256" && p.Curve == elliptic.P256() || k.Algorithm == "ecdsap384sha384" && p.Curve == elliptic.P384() {
				return p, nil
			}
		case ed25519.PrivateKey:
			if k.Algorithm == "ed25519" {
				return p, nil
			}
		case *rsa.PrivateKey:
			if n := p.N.BitLen(); k.Algorithm == "rsasha256" && n >= 1024 && n <= 4096 {
				return p, nil
			}
		}
		return nil, fmt.Errorf("the key is not one for %s", k.Algorithm)
	}
	curve, size := elliptic.P256(), 32
	switch k.Algorithm {
	case "rsasha256":
		return nil, errors.New("an RSA key must have the format PKCS #8")
	case "ed25519":
		if len(b) != ed25519.SeedSize {
			return nil, fmt.Errorf("a key for ed25519 has %d bytes, not %d", ed25519.SeedSize, len(b))
		}
		return ed25519.NewKeyFromSeed(b), nil
	case "ecdsap384sha384":
		curve, size = elliptic.P384(), 48
	}
	if len(b) != size {
		return nil, fmt.Errorf("a key for %s has %d bytes, not %d", k.Algorithm, size, len(b))
	}
	p, err := ecdsa.ParseRawPrivateKey(curve, b)
	if err != nil {
		return nil, fmt.Errorf("not a key for %s", k.Algorithm)
	}
	return p, nil
}

// Validate tells whether the key can be used.
func (k Key) Validate() error {
	_, err := k.signer()
	return err
}

// pem returns the key in the format that keymgr reads.
func (k Key) pem() ([]byte, error) {
	s, err := k.signer()
	if err != nil {
		return nil, err
	}
	b, err := x509.MarshalPKCS8PrivateKey(s)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}), nil
}

// record returns the contents of the DNSKEY record (RFC 4034, 2.1).
func (k Key) record() ([]byte, error) {
	s, err := k.signer()
	if err != nil {
		return nil, err
	}
	out := []byte{1, 0, 3, algorithms[k.Algorithm]}
	if k.Role != ZSK {
		out[1] = 1
	}
	switch p := s.Public().(type) {
	case *ecdsa.PublicKey:
		var e *ecdh.PublicKey
		if e, err = p.ECDH(); err != nil {
			return nil, err
		}
		out = append(out, e.Bytes()[1:]...) // both coordinates, without what says so
	case ed25519.PublicKey:
		out = append(out, p...)
	case *rsa.PublicKey:
		e := big.NewInt(int64(p.E)).Bytes()
		out = append(append(append(out, byte(len(e))), e...), p.N.Bytes()...)
	}
	return out, nil
}

// tag returns the number that helps to find the key of a record (RFC 4034, appendix B).
func tag(record []byte) uint16 {
	var n uint32
	for i, b := range record {
		if i%2 == 0 {
			n += uint32(b) << 8
		} else {
			n += uint32(b)
		}
	}
	return uint16(n + n>>16)
}

// status describes the key in a zone.
func (k Key) status(zone string) (KeyStatus, error) {
	r, err := k.record()
	if err != nil {
		return KeyStatus{}, err
	}
	s := KeyStatus{Name: k.Name, Role: k.Role, Algorithm: k.Algorithm, Tag: tag(r), Signs: !k.PublishOnly}
	if k.Role != ZSK {
		sum := sha256.Sum256(append(wireName(zone), r...))
		s.DS = fmt.Sprintf("%s. IN DS %d %d 2 %X", zone, s.Tag, algorithms[k.Algorithm], sum)
	}
	return s, nil
}

func wireName(zone string) (out []byte) {
	for l := range strings.SplitSeq(zone, ".") {
		out = append(append(out, byte(len(l))), l...)
	}
	return append(out, 0)
}

// CheckKeys tells whether keys can sign a zone together. Each algorithm needs to sign
// both the keys and everything else, or some resolvers refuse the zone.
func CheckKeys(keys []Key) error {
	type signs struct{ keys, rest bool }
	all, known := map[string]signs{}, map[string]string{}
	var order []string
	for _, k := range keys {
		r, err := k.record()
		if err != nil {
			return fmt.Errorf("key %s: %w", k.Name, err)
		}
		public := string(r[4:])
		if other, ok := known[public]; ok {
			return fmt.Errorf("keys %s and %s are the same", other, k.Name)
		}
		known[public] = k.Name
		s, ok := all[k.Algorithm]
		if !ok {
			order = append(order, k.Algorithm)
		}
		if !k.PublishOnly {
			s.keys, s.rest = s.keys || k.Role != ZSK, s.rest || k.Role != KSK
		}
		all[k.Algorithm] = s
	}
	for _, a := range order {
		if s := all[a]; !s.keys || !s.rest {
			return fmt.Errorf("the keys for %s do not sign everything: needs a csk, or a ksk and a zsk, that are not publish-only", a)
		}
	}
	return nil
}
