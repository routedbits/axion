package relay

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Peer is an established BGP session.
type Peer struct {
	Instance string
	Key
}

// Key is all that BMP says about who a message is about.
type Key struct {
	Address netip.Addr
	AS      uint32
	ID      netip.Addr
}

// Distinguisher is a route distinguisher (RFC 4364) as it is sent.
type Distinguisher [8]byte

// ParseDistinguisher reads the forms AS:number and address:number.
func ParseDistinguisher(s string) (d Distinguisher, err error) {
	bad := fmt.Errorf("%q is not a route distinguisher such as 65000:1 or 192.0.2.1:1", s)
	admin, number, _ := strings.Cut(s, ":")
	n, err := strconv.ParseUint(number, 10, 32)
	if err != nil {
		return d, bad
	}
	if a, err := netip.ParseAddr(admin); err == nil && a.Is4() && !a.IsUnspecified() && n <= 0xffff {
		d[1] = 1
		copy(d[2:], a.AsSlice())
		binary.BigEndian.PutUint16(d[6:], uint16(n))
		return d, nil
	}
	as, err := strconv.ParseUint(admin, 10, 32)
	switch {
	case err != nil || as == 0:
		return d, bad
	case as <= 0xffff:
		binary.BigEndian.PutUint16(d[2:], uint16(as))
		binary.BigEndian.PutUint32(d[4:], uint32(n))
	case n <= 0xffff:
		d[1] = 2
		binary.BigEndian.PutUint32(d[2:], uint32(as))
		binary.BigEndian.PutUint16(d[6:], uint16(n))
	default:
		return d, fmt.Errorf("%s: with a 4-byte AS, the number is at most 65535", s)
	}
	return d, nil
}

func (d Distinguisher) String() string {
	switch d[1] {
	case 1:
		return fmt.Sprintf("%s:%d", netip.AddrFrom4([4]byte(d[2:6])), binary.BigEndian.Uint16(d[6:]))
	case 2:
		return fmt.Sprintf("%d:%d", binary.BigEndian.Uint32(d[2:]), binary.BigEndian.Uint16(d[6:]))
	}
	return fmt.Sprintf("%d:%d", binary.BigEndian.Uint16(d[2:]), binary.BigEndian.Uint32(d[4:]))
}

// Labels are the route distinguishers of instances, as text that can be
// compared: "blue=65000:2 red=65000:1".
type Labels string

func (l Labels) parse() map[string]Distinguisher {
	out := map[string]Distinguisher{}
	for _, f := range strings.Fields(string(l)) {
		name, rd, _ := strings.Cut(f, "=")
		if d, err := ParseDistinguisher(rd); err == nil { // validated by the schema
			out[name] = d
		}
	}
	return out
}

// The format of BMP, RFC 7854.
const (
	version      = 3
	headerSize   = 6
	peerSize     = 42
	maxMessage   = 1 << 20 // much more than two BGP messages
	routes       = 0
	peerDown     = 2
	peerUp       = 3
	initiation   = 4
	termination  = 5
	typeRD       = 1 // kind of peer
	flagIPv6     = 0x80
	snapshotTime = time.Second
	queryTimeout = 30 * time.Second
)

var errSameKey = errors.New("a neighbor with the same address, AS and router ID has come up in another instance")

type label struct {
	Distinguisher
	set   bool // or leave the messages alone
	mixed bool // more than one instance has such a neighbor
	peers int
}

// labeler adds the instance to the messages of BIRD, which does not tell.
type labeler struct {
	rd       map[string]Distinguisher
	sessions func(context.Context) ([]Peer, error)
	log      *slog.Logger

	known map[Key]*label
	seen  []Peer
	at    time.Time
}

// copy passes messages on until one side is gone.
func (l *labeler) copy(ctx context.Context, w io.Writer, r io.Reader) error {
	in, out := bufio.NewReaderSize(r, 64<<10), bufio.NewWriterSize(w, 64<<10)
	var msg []byte
	for {
		if in.Buffered() == 0 { // BIRD has nothing more to say for now
			if err := out.Flush(); err != nil {
				return err
			}
		}
		var head [headerSize]byte
		if _, err := io.ReadFull(in, head[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		n := binary.BigEndian.Uint32(head[1:])
		if head[0] != version || n < headerSize || n > maxMessage {
			return errors.New("unexpected BMP message")
		}
		if int(n) > cap(msg) {
			msg = make([]byte, n)
		}
		msg = msg[:n]
		copy(msg, head[:])
		if _, err := io.ReadFull(in, msg[headerSize:]); err != nil {
			return err
		}
		if err := l.message(ctx, msg); err != nil {
			return errors.Join(err, out.Flush())
		}
		if _, err := out.Write(msg); err != nil {
			return err
		}
	}
}

// message puts the label into a message.
func (l *labeler) message(ctx context.Context, msg []byte) error {
	kind := msg[5]
	if kind == initiation || kind == termination {
		return nil
	}
	if len(msg) < headerSize+peerSize {
		return errors.New("BMP message is too short")
	}
	peer := msg[headerSize:]
	k := Key{AS: binary.BigEndian.Uint32(peer[26:]), ID: netip.AddrFrom4([4]byte(peer[30:34]))}
	if peer[1]&flagIPv6 != 0 {
		k.Address = netip.AddrFrom16([16]byte(peer[10:26]))
	} else {
		k.Address = netip.AddrFrom4([4]byte(peer[22:26]))
	}
	x := l.known[k]
	if x == nil || kind == peerUp {
		if x != nil && !x.mixed {
			// From here on the messages about both look the same. Begin again,
			// so that nothing gets the wrong label.
			return errSameKey
		}
		if x == nil {
			var err error
			if x, err = l.find(ctx, k); err != nil {
				return err
			}
			l.known[k] = x
		}
		x.peers++
	}
	if x.set {
		peer[0] = typeRD
		copy(peer[2:10], x.Distinguisher[:])
	}
	if kind == peerDown {
		if x.peers--; x.peers <= 0 {
			delete(l.known, k)
		}
	}
	return nil
}

// find asks BIRD which instance has a neighbor.
func (l *labeler) find(ctx context.Context, k Key) (*label, error) {
	var in map[string]bool
	match := func(same func(Peer) bool) bool {
		in = map[string]bool{}
		for _, p := range l.seen {
			if same(p) {
				in[p.Instance] = true
			}
		}
		return len(in) > 0
	}
	exact := func(p Peer) bool { return p.Key == k }
	if time.Since(l.at) > snapshotTime || !match(exact) {
		ctx, cancel := context.WithTimeout(ctx, queryTimeout)
		defer cancel()
		var err error
		if l.seen, err = l.sessions(ctx); err != nil {
			return nil, fmt.Errorf("find the instance of a neighbor: %w", err)
		}
		l.at = time.Now()
	}
	// It may be down again already, then BIRD does not know its ID any more.
	if !match(exact) {
		match(func(p Peer) bool { return p.Address == k.Address })
	}
	if len(in) > 1 {
		l.log.Warn("several instances have a neighbor with the same address, AS and router ID, BMP cannot tell them apart", "neighbor", k.Address)
		return &label{mixed: true}, nil
	}
	for name := range in {
		rd, ok := l.rd[name]
		return &label{Distinguisher: rd, set: ok}, nil
	}
	return &label{}, nil
}
