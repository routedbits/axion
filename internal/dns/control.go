package dns

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"
	"unicode"
)

const (
	askTime = time.Second // for an answer about a zone
	// maxReply is more than Knot says about the apex of a zone. Somebody who has taken it
	// over could go on forever.
	maxReply = 256 << 10
	maxText  = 300 // characters of a message
	// Clocks of two machines that are both right may differ a bit, and Knot dates its
	// signatures back.
	clockMargin = time.Hour
)

var (
	// errGone means that nothing listens.
	errGone = errors.New("the server does not run")
	// errSilent means that the server did not answer in time.
	errSilent = errors.New("the server does not react")
)

// record is what Knot says about one: the parts of a unit by their number.
type record map[byte]string

// Numbers of the protocol of knotc: kinds of units, and after partBase the parts of one.
const (
	unitEnd     = 0
	unitBlock   = 3
	partBase    = 0x10
	partCommand = partBase + 0
	partFlags   = partBase + 1
	partError   = partBase + 2
	partZone    = partBase + 6
	partOwner   = partBase + 7
	partType    = partBase + 9
	partData    = partBase + 10
)

// control sends a command to Knot, as knotc would. Strangers cannot reach this socket, and
// its threads do nothing else. So it answers at once, whatever they do to the ports for
// questions: they can take all connections, or all of the limit for answers.
func control(ctx context.Context, socket string, limit time.Duration, parts record) ([]record, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) {
		return nil, errGone
	}
	if err != nil {
		return nil, errSilent
	}
	defer func() { _ = c.Close() }()
	defer context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })()
	q := []byte{1}
	for i := byte(partBase); i <= partData; i++ {
		if s, ok := parts[i]; ok {
			q = append(binary.BigEndian.AppendUint16(append(q, i), uint16(len(s))), s...)
		}
	}
	if _, err := c.Write(append(q, unitBlock)); err != nil {
		return nil, errGone
	}
	out, err := readReply(bufio.NewReader(io.LimitReader(c, maxReply)))
	switch {
	case err == nil:
		_, _ = c.Write([]byte{unitEnd})
		return out, nil
	case ctx.Err() != nil:
		return nil, errSilent
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET):
		return nil, errors.New("the server ended before its answer")
	}
	return nil, err
}

func readReply(r *bufio.Reader) (out []record, err error) {
	for {
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if b == unitEnd || b == unitBlock {
			break
		}
		if b < partBase {
			out = append(out, record{})
			continue
		}
		var size [2]byte
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return nil, err
		}
		s := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(r, s); err != nil {
			return nil, err
		}
		if len(out) == 0 {
			return nil, errors.New("the server sent something else than an answer")
		}
		out[len(out)-1][b] = string(s)
	}
	for _, u := range out {
		if s, ok := u[partError]; ok {
			return nil, errors.New(clean(s))
		}
	}
	return out, nil
}

// clean makes a message of another program fit to be shown: it must not control terminals,
// nor fill them.
func clean(s string) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }), " ")
	if r := []rune(s); len(r) > maxText {
		s = string(r[:maxText]) + "..."
	}
	return s
}

// look finds out whether a server has a zone that resolvers accept, and until when its
// first signature is valid.
func look(ctx context.Context, socket, zone string, signed bool) (until time.Time, err error) {
	kind := "SOA"
	if signed {
		kind = "RRSIG"
	}
	l, err := control(ctx, socket, askTime, record{partCommand: "zone-read", partZone: zone, partOwner: "@", partType: kind})
	if err != nil || !signed {
		return until, err
	}
	return validity(l, time.Now())
}

// validity reads signatures: type, algorithm, labels, TTL, end, beginning, and so on.
func validity(l []record, now time.Time) (until time.Time, err error) {
	for _, r := range l {
		f := strings.Fields(r[partData])
		if len(f) < 9 {
			return until, errors.New("a signature is damaged")
		}
		end, err1 := time.Parse("20060102150405", f[4])
		begin, err2 := time.Parse("20060102150405", f[5])
		if err := errors.Join(err1, err2); err != nil {
			return until, errors.New("a signature is damaged")
		}
		// The clock was wrong when the zone was signed, or it is now. Either way, signing
		// again is what helps.
		switch {
		case end.Before(now):
			return until, errors.New("the signatures have expired")
		case begin.After(now), end.After(now.Add(signatureDays*24*time.Hour + clockMargin)):
			return until, errors.New("the signatures are from the future, the clock was wrong")
		}
		if until.IsZero() || end.Before(until) {
			until = end
		}
	}
	if until.IsZero() {
		return until, errors.New("the zone has no signatures")
	}
	return until, nil
}

// load has a server read the file of a zone, and waits until it has done that and signed
// the zone. If that fails, the old contents stay.
func load(ctx context.Context, socket, zone string, limit time.Duration) error {
	_, err := control(ctx, socket, limit, record{partCommand: "zone-reload", partFlags: "B", partZone: zone})
	if errors.Is(err, errSilent) {
		return fmt.Errorf("not loaded after %v", limit.Round(time.Second))
	}
	return err
}
