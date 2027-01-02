package dnsprovider

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Algorithms for keys, the default first. MD5 and SHA-1 are left out on purpose.
var Algorithms = []string{"hmac-sha256", "hmac-sha384", "hmac-sha512"}

const (
	minSecret  = 16 // bytes
	headerSize = 12
	typeTSIG   = 250
	classAny   = 255
	clockSkew  = 300 // seconds that the clocks may differ

	badSignature = 16
	badKey       = 17
	badTime      = 18
)

// ParseSecret checks the secret of a key.
func ParseSecret(s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", errors.New("not in base64, as other programs write it")
	}
	if len(b) < minSecret {
		return "", fmt.Errorf("shorter than %d bytes", minSecret)
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// signer signs one message and checks the answer to it (RFC 8945).
type signer struct {
	name      string // of the key, for errors
	key, algo []byte // names as they are sent
	hash      func() hash.Hash
	secret    []byte
	mac       []byte // of the request
}

func newSigner(s Server) (*signer, error) {
	out := &signer{name: s.Key, key: wireName(s.Key), algo: wireName(s.Algorithm)}
	switch s.Algorithm {
	case "hmac-sha256":
		out.hash = sha256.New
	case "hmac-sha384":
		out.hash = sha512.New384
	case "hmac-sha512":
		out.hash = sha512.New
	default:
		return nil, fmt.Errorf("unknown algorithm %s", s.Algorithm)
	}
	var err error
	out.secret, err = base64.StdEncoding.DecodeString(s.Secret)
	return out, err
}

// wireName encodes a name whose labels have been checked.
func wireName(s string) (out []byte) {
	for l := range strings.SplitSeq(strings.ToLower(s), ".") {
		out = append(append(out, byte(len(l))), l...)
	}
	return append(out, 0)
}

// tsig is what the record says besides its names.
type tsig struct {
	time  uint64 // 48 bits
	skew  uint16
	mac   []byte
	id    uint16
	code  uint16
	other []byte
}

func appendTime(b []byte, t uint64, skew uint16) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(t>>32))
	b = binary.BigEndian.AppendUint32(b, uint32(t))
	return binary.BigEndian.AppendUint16(b, skew)
}

func appendSized(b, data []byte) []byte {
	return append(binary.BigEndian.AppendUint16(b, uint16(len(data))), data...)
}

func (s *signer) sum(before, msg []byte, t tsig) []byte {
	h := hmac.New(s.hash, s.secret)
	h.Write(before)
	h.Write(msg)
	b := append([]byte(nil), s.key...)
	b = append(b, 0, classAny, 0, 0, 0, 0)
	b = appendTime(append(b, s.algo...), t.time, t.skew)
	b = binary.BigEndian.AppendUint16(b, t.code)
	h.Write(appendSized(b, t.other))
	return h.Sum(nil)
}

// sign returns a message with a signature at its end.
func (s *signer) sign(msg []byte, now time.Time) []byte {
	t := tsig{time: uint64(now.Unix()), skew: clockSkew}
	s.mac = s.sum(nil, msg, t)
	data := appendSized(appendTime(append([]byte(nil), s.algo...), t.time, t.skew), s.mac)
	data = append(data, msg[:2]...)
	data = append(data, 0, 0, 0, 0) // no error, nothing else
	out := append(append([]byte(nil), msg...), s.key...)
	out = append(out, 0, typeTSIG, 0, classAny, 0, 0, 0, 0)
	out = appendSized(out, data)
	binary.BigEndian.PutUint16(out[10:], binary.BigEndian.Uint16(out[10:])+1)
	return out
}

// reader takes a message apart. After the end, it only returns zeros.
type reader struct {
	b   []byte
	pos int
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n > len(r.b)-r.pos {
		r.bad = true
		return make([]byte, min(n, 8))
	}
	r.pos += n
	return r.b[r.pos-n : r.pos]
}

func (r *reader) u16() uint16 { return binary.BigEndian.Uint16(r.take(2)) }

// name returns a name as it is sent, and skips one that refers to another.
func (r *reader) name() (out []byte) {
	for !r.bad {
		n := r.take(1)[0]
		switch {
		case n == 0:
			return append(out, 0)
		case n >= 0xc0:
			r.take(1)
			return nil
		case n > 63:
			r.bad = true
		default:
			out = append(append(out, n), r.take(int(n))...)
		}
	}
	return nil
}

var errUnsigned = errors.New("the answer is not signed")

// verify returns an answer without its signature, if that is right.
func (s *signer) verify(msg []byte, now time.Time) ([]byte, error) {
	if len(msg) < headerSize {
		return nil, errors.New("unreadable answer")
	}
	count := func(i int) int { return int(binary.BigEndian.Uint16(msg[i:])) }
	refused := func() error {
		switch code := dnsmessage.RCode(msg[3] & 0xf); code {
		case dnsmessage.RCodeSuccess:
			return errUnsigned
		case dnsmessage.RCodeRefused:
			return fmt.Errorf("refuses the request, either for this domain or for the key %s", s.name)
		case codeForeign:
			return fmt.Errorf("does not accept the key %s", s.name)
		default:
			return fmt.Errorf("refuses the request with the code %d, and %w", code, errUnsigned)
		}
	}
	if count(10) == 0 {
		return nil, refused()
	}
	r := &reader{b: msg, pos: headerSize}
	for range count(4) {
		r.name()
		r.take(4)
	}
	for i := 0; i < count(6)+count(8)+count(10)-1 && !r.bad; i++ {
		r.name()
		r.take(8)
		r.take(int(r.u16()))
	}
	end := r.pos // of what is signed
	r.name()
	kind := r.u16()
	r.take(6)
	size := int(r.u16())
	if r.bad || kind != typeTSIG || size != len(msg)-r.pos {
		return nil, refused()
	}
	algo := r.name()
	t := tsig{time: uint64(r.u16())<<32 | uint64(binary.BigEndian.Uint32(r.take(4))), skew: r.u16()}
	t.mac = r.take(int(r.u16()))
	t.id, t.code = r.u16(), r.u16()
	t.other = r.take(int(r.u16()))
	switch {
	case r.bad || r.pos != len(msg):
		return nil, errors.New("unreadable signature")
	case t.code == badKey: // the server cannot sign this, as it has no key in common
		return nil, fmt.Errorf("does not accept the key %s", s.name)
	case t.code == badSignature:
		return nil, fmt.Errorf("has another secret for the key %s", s.name)
	}
	out := append([]byte(nil), msg[:end]...)
	binary.BigEndian.PutUint16(out, t.id)
	binary.BigEndian.PutUint16(out[10:], binary.BigEndian.Uint16(out[10:])-1)
	// The name of the key may be shortened. That it is right follows from the signature.
	if strings.ToLower(string(algo)) != string(s.algo) || !hmac.Equal(t.mac, s.sum(appendSized(nil, s.mac), out, t)) {
		return nil, errors.New("the signature of the answer is wrong")
	}
	if t.code == badTime {
		return nil, errors.New("its clock and that of the router differ too much")
	}
	if t.code != 0 {
		return nil, fmt.Errorf("refuses the signature with the code %d", t.code)
	}
	if d := now.Sub(time.Unix(int64(t.time), 0)).Abs(); d > clockSkew*time.Second {
		return nil, errors.New("the answer is from another time")
	}
	return out, nil
}
