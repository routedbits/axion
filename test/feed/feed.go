// Package feed speaks just enough BGP to send a synthetic full table.
package feed

import (
	"bufio"
	"encoding/binary"
	"io"
	"math/rand"
	"net"
	"time"
)

// Table describes a table with the shape of that of the internet. The same
// table has the same prefixes with every seed, but other paths.
type Table struct {
	AS     uint32 // of the sender
	IPv4   int    // number of prefixes
	IPv6   int
	Paths  int // number of different attribute sets
	Seed   int64
	Router [4]byte // router ID of the sender, and the next hop
}

// Internet is about the size of the full table at the end of 2026.
var Internet = Table{AS: 65010, IPv4: 1050000, IPv6: 240000, Paths: 180000, Seed: 1, Router: [4]byte{10, 0, 2, 2}}

// Types of messages and path attributes.
const (
	msgOpen      = 1
	msgUpdate    = 2
	msgKeepalive = 4

	attrOrigin      = 1
	attrPath        = 2
	attrNextHop     = 3
	attrCommunities = 8
	attrReachable   = 14
)

func message(kind byte, body []byte) []byte {
	b := make([]byte, 19, 19+len(body))
	for i := range 16 {
		b[i] = 0xff
	}
	binary.BigEndian.PutUint16(b[16:], uint16(19+len(body))) //nolint:gosec // at most 4096
	b[18] = kind
	return append(b, body...)
}

func attribute(flags, kind byte, value []byte) []byte {
	const extendedLength = 0x10
	return append([]byte{flags | extendedLength, kind, byte(len(value) >> 8), byte(len(value))}, value...)
}

func update(attributes, prefixes []byte) []byte {
	u := append([]byte{0, 0, byte(len(attributes) >> 8), byte(len(attributes))}, attributes...)
	return message(msgUpdate, append(u, prefixes...))
}

// Serve sends the table to everyone who connects, until l is closed.
func (t Table) Serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = c.Close() }()
			t.send(c)
		}()
	}
}

func (t Table) send(c net.Conn) {
	gone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, c)
		close(gone)
	}()
	w := bufio.NewWriterSize(c, 1<<20)
	write := func(b []byte) { _, _ = w.Write(b) } // Flush returns the error
	capabilities := []byte{1, 4, 0, 1, 0, 1, 1, 4, 0, 2, 0, 1, 65, 4}
	capabilities = append(binary.BigEndian.AppendUint32(capabilities, t.AS), 2, 0)
	const holdTime = 240
	open := append([]byte{4, 0x5b, 0xa0, 0, holdTime}, t.Router[:]...) // AS 23456 stands for one with four bytes
	open = append(open, byte(len(capabilities)+2), 2, byte(len(capabilities)))
	write(message(msgOpen, append(open, capabilities...)))
	write(message(msgKeepalive, nil))
	t.routes(write)
	for w.Flush() == nil {
		select {
		case <-gone:
			return
		case <-time.After(holdTime / 4 * time.Second):
			write(message(msgKeepalive, nil))
		}
	}
}

func (t Table) routes(write func([]byte)) {
	paths := rand.New(rand.NewSource(t.Seed)) //nolint:gosec // must be reproducible
	sizes := rand.New(rand.NewSource(99))     //nolint:gosec // see above
	gaps := rand.New(rand.NewSource(98))      //nolint:gosec // see above
	perPath := (t.IPv4+t.IPv6)/t.Paths + 1
	next4, next6 := uint32(1<<24), uint64(0x2001_0000_0000) // the first 48 bits
	for n4, n6 := 0, 0; n4 < t.IPv4 || n6 < t.IPv6; {
		common := t.path(paths)
		if n4 < t.IPv4 {
			var prefixes []byte
			for j := 0; j < 1+paths.Intn(2*perPath) && n4 < t.IPv4; j++ {
				bits := []int{24, 24, 24, 24, 24, 24, 24, 20, 22, 22}[sizes.Intn(10)]
				step := uint32(1) << (32 - bits)
				next4 = (next4 + step - 1) &^ (step - 1)
				prefixes = append(prefixes, byte(bits), byte(next4>>24), byte(next4>>16), byte(next4>>8))
				if next4 += step; next4>>24 == 10 || next4>>24 == 127 {
					next4 += 1 << 24
				}
				n4++
			}
			write(update(append(common[:len(common):len(common)], attribute(0x40, attrNextHop, t.Router[:])...), prefixes))
		}
		if n6 < t.IPv6 && (n4 >= t.IPv4 || paths.Intn(4) == 0) {
			reach := []byte{0, 2, 1, 16, 0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, t.Router[3], 0}
			for j := 0; j < 1+paths.Intn(2*perPath) && n6 < t.IPv6; j++ {
				next6 += uint64(1 + gaps.Intn(3)) //nolint:gosec // small
				reach = append(reach, 48, byte(next6>>40), byte(next6>>32), byte(next6>>24), byte(next6>>16), byte(next6>>8), byte(next6))
				n6++
			}
			write(update(append(common[:len(common):len(common)], attribute(0x80, attrReachable, reach)...), nil))
		}
	}
}

// path returns the attributes that several prefixes share.
func (t Table) path(r *rand.Rand) []byte {
	hops := 2 + r.Intn(5)
	path := binary.BigEndian.AppendUint32([]byte{2, byte(hops)}, t.AS)
	for range hops - 1 {
		as := uint32(1000 + r.Intn(400000)) //nolint:gosec // small
		if as >= 64496 && as <= 65551 {
			as += 1 << 20 // private numbers may be that of the receiver, which would see a loop
		}
		path = binary.BigEndian.AppendUint32(path, as)
	}
	out := append(attribute(0x40, attrOrigin, []byte{0}), attribute(0x40, attrPath, path)...)
	var communities []byte
	for range r.Intn(9) {
		communities = binary.BigEndian.AppendUint32(communities, r.Uint32())
	}
	if len(communities) > 0 {
		out = append(out, attribute(0xc0, attrCommunities, communities)...)
	}
	return out
}
