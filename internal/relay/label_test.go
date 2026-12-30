package relay

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"testing"
)

func TestDistinguisher(t *testing.T) {
	for in, want := range map[string]Distinguisher{
		"65000:1":          {0, 0, 0xfd, 0xe8, 0, 0, 0, 1},
		"65000:4294967295": {0, 0, 0xfd, 0xe8, 0xff, 0xff, 0xff, 0xff},
		"192.0.2.1:7":      {0, 1, 192, 0, 2, 1, 0, 7},
		"4200000000:7":     {0, 2, 0xfa, 0x56, 0xea, 0, 0, 7},
	} {
		if d, err := ParseDistinguisher(in); err != nil || d != want || d.String() != in {
			t.Errorf("%s: %v, %v", in, d, err)
		}
	}
	for _, bad := range []string{"", "1", "65000:", ":1", "0:1", "65000:4294967296", "4200000000:65536", "192.0.2.1:65536", "0.0.0.0:1", "::1:1", "a:1", "65000:1:1", "-1:1"} {
		if d, err := ParseDistinguisher(bad); err == nil {
			t.Errorf("%q: %v", bad, d)
		}
	}
}

func key(address, id string) Key {
	return Key{netip.MustParseAddr(address), 65001, netip.MustParseAddr(id)}
}

// message has the format of BIRD, which knows no distinguisher.
func message(kind byte, k Key) []byte {
	b := make([]byte, headerSize+peerSize, 100)
	b[0], b[5] = version, kind
	p := b[headerSize:]
	if k.Address.Is6() {
		p[1] = flagIPv6
		copy(p[10:], k.Address.AsSlice())
	} else {
		copy(p[22:], k.Address.AsSlice())
	}
	binary.BigEndian.PutUint32(p[26:], k.AS)
	copy(p[30:], k.ID.AsSlice())
	b = append(b, "content"...)
	binary.BigEndian.PutUint32(b[1:], uint32(len(b)))
	return b
}

func TestLabels(t *testing.T) {
	red, blue := key("10.0.0.1", "1.1.1.1"), key("10.0.0.1", "2.2.2.2") // the same address
	six, own, twice := key("2001:db8::1", "3.3.3.3"), key("192.0.2.1", "4.4.4.4"), key("10.0.0.5", "5.5.5.5")
	sessions := []Peer{{"red", red}, {"blue", blue}, {"blue", six}, {"", own}, {"red", twice}}
	queries := 0
	begin := func() *labeler {
		return &labeler{rd: Labels("blue=65000:2 red=65000:1").parse(), log: slog.New(slog.DiscardHandler), known: map[Key]*label{},
			sessions: func(context.Context) ([]Peer, error) { queries++; return sessions, nil }}
	}
	l := begin()
	send := func(msgs ...[]byte) ([]byte, error) {
		var out bytes.Buffer
		err := l.copy(t.Context(), &out, bytes.NewReader(bytes.Join(msgs, nil)))
		return out.Bytes(), err
	}
	// check sends messages and compares the labels that they get.
	check := func(kind byte, k Key, want string) {
		t.Helper()
		in := message(kind, k)
		out, err := send(in)
		if err != nil || len(out) != len(in) {
			t.Fatalf("%v, %d bytes", err, len(out))
		}
		if want != "" {
			d, err := ParseDistinguisher(want)
			if err != nil {
				t.Fatal(err)
			}
			in[headerSize] = typeRD
			copy(in[headerSize+2:], d[:])
		}
		if !bytes.Equal(in, out) {
			t.Errorf("message %d about %v:\n%x, want\n%x", kind, k, out, in)
		}
	}
	hello := []byte{version, 0, 0, 0, headerSize + 1, initiation, 'x'}
	if out, err := send(hello); err != nil || !bytes.Equal(out, hello) {
		t.Errorf("%x, %v", out, err)
	}
	for _, kind := range []byte{peerUp, routes, peerDown, peerUp, routes} {
		check(kind, red, "65000:1")
		check(kind, blue, "65000:2")
		check(kind, six, "65000:2")
		check(kind, own, "")
	}
	if queries > 2 {
		t.Errorf("BIRD was asked %d times", queries)
	}

	// The router ID is gone when the session is.
	sessions[1].ID = netip.Addr{}
	sessions[0].Address = netip.MustParseAddr("10.0.0.99")
	l = begin()
	check(peerUp, blue, "65000:2")

	// The same neighbor in two instances: better no label than a wrong one.
	l = begin()
	check(peerUp, twice, "65000:1")
	sessions = append(sessions, Peer{"blue", twice})
	if out, err := send(message(peerUp, twice)); !errors.Is(err, errSameKey) || len(out) != 0 {
		t.Errorf("%x, %v", out, err)
	}
	l = begin()
	for _, kind := range []byte{peerUp, peerUp, routes, peerDown, routes, peerDown} {
		check(kind, twice, "")
	}
	if len(l.known) != 0 {
		t.Errorf("left over: %v", l.known)
	}

	l.sessions = func(context.Context) ([]Peer, error) { return nil, io.ErrClosedPipe }
	l.seen = nil
	if _, err := send(message(peerUp, red)); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("err = %v", err)
	}
	for _, bad := range [][]byte{{2, 0, 0, 0, 6, 4}, {3, 0, 0, 0, 5, 4}, {3, 0xff, 0, 0, 0, 0}, {3, 0, 0, 0, 7, 0, 0}, {3, 0, 0, 0, 9, 4, 0}} {
		if _, err := send(bad); err == nil {
			t.Errorf("%x accepted", bad)
		}
	}
}
