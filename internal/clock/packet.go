package clock

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// The header of NTP version 4, RFC 5905.
const (
	size       = 48
	request    = 4<<3 | 3 // version 4, client
	modeServer = 4
	unsynced   = 3 // leap indicator
	maxStratum = 15
	// Seconds between 1900, where NTP begins, and 1970.
	epoch = 2208988800
	// Servers whose own time is this uncertain are of no use.
	maxDistance = time.Second
	// What the clocks may drift apart while a packet travels, and the
	// resolution of clocks.
	minDistance = time.Millisecond
)

// timestamp converts from the format of NTP. Its seconds start again in 2036.
func timestamp(b []byte) time.Time {
	sec, frac := int64(binary.BigEndian.Uint32(b)), int64(binary.BigEndian.Uint32(b[4:]))
	if sec < epoch { // before 1970, so it is after 2036
		sec += 1 << 32
	}
	return time.Unix(sec-epoch, frac*int64(time.Second)>>32)
}

func short(b []byte) time.Duration {
	return time.Duration(int64(binary.BigEndian.Uint32(b)) * int64(time.Second) >> 16)
}

// measure asks a server for the time.
func measure(ctx context.Context, conn net.Conn, s *Source) error {
	if t, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(t)
	}
	b := make([]byte, size)
	b[0] = request
	// Not the time, which nobody has to know, but a number that others cannot
	// guess: whoever does not see the packet cannot forge an answer.
	if _, err := rand.Read(b[40:48]); err != nil {
		return err
	}
	nonce := [8]byte(b[40:48])
	sent := time.Now()
	if _, err := conn.Write(b); err != nil {
		return err
	}
	in := make([]byte, 512)
	for {
		n, err := conn.Read(in)
		received := time.Now()
		if err != nil {
			return err
		}
		if n < size || in[0]&7 != modeServer || [8]byte(in[24:32]) != nonce {
			continue // not the answer
		}
		if in[1] == 0 {
			return fmt.Errorf("the server refuses: %q", in[12:16])
		}
		s.Stratum = int(in[1])
		if in[0]>>6 == unsynced || s.Stratum > maxStratum || binary.BigEndian.Uint64(in[40:]) == 0 {
			return errors.New("the server does not know the time itself")
		}
		arrived, left := timestamp(in[32:]), timestamp(in[40:])
		// The time that passed is measured without the clock that is wrong.
		s.Delay = max(received.Sub(sent)-left.Sub(arrived), 0)
		wall := sent.Round(0) // without the monotonic part
		s.Offset = (arrived.Sub(wall) + left.Sub(wall.Add(received.Sub(sent)))) / 2
		s.distance = s.Delay/2 + short(in[4:])/2 + short(in[8:]) + minDistance
		if s.distance > maxDistance {
			return fmt.Errorf("the time of the server may be wrong by %v", s.distance.Round(time.Millisecond))
		}
		return nil
	}
}
