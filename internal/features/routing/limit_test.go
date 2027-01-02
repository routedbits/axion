package routing

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/bird"
)

// TestLimitWhileClosing: a neighbor sends too many prefixes and closes the session in the same moment.
// The limit still counts: the session stays down with this reason until it is cleared.
func TestLimitWhileClosing(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("bird is not installed (make test)")
	}
	type neighbor struct {
		address, limit string
		ipv6           bool
	}
	neighbors := []neighbor{
		{"127.0.1.1", "prefix-limit", false}, {"127.0.1.2", "receive-limit", false},
		{"127.0.1.3", "prefix-limit", true}, {"127.0.1.4", "receive-limit", true},
	}
	var b strings.Builder
	for _, n := range neighbors {
		family := map[bool]string{false: "inet", true: "inet6"}[n.ipv6]
		fmt.Fprintf(&b, "neighbor %s { family %s { %s 2; } }\n", n.address, family, n.limit)
	}
	d := run(t, Render(parse(t, `policy-options { policy-statement ALL { term all { then accept; } } }
routing-options { router-id 192.0.2.1; autonomous-system 65000; }
protocols { bgp { group g { type external; multihop 2; peer-as 65010; passive; import ALL;
`+b.String()+"} } }")))

	for round := range 3 {
		for _, n := range neighbors {
			what := fmt.Sprintf("%s of %s, round %d", n.limit, n.address, round)
			eventually(t, what+": session", "", func() string {
				if err := exceed(n.address, n.ipv6); err != nil {
					return err.Error()
				}
				return ""
			})
			eventually(t, what, "Down: Automatic shutdown: Route limit exceeded", func() string {
				l, err := d.Sessions(t.Context())
				i := slices.IndexFunc(l, func(s *bird.Session) bool { return s.Neighbor == n.address })
				if i < 0 {
					return fmt.Sprint("no session ", err)
				}
				return l[i].State + ": " + l[i].LastError
			})
			if err := d.Clear(t.Context(), "", n.address, false); err != nil {
				t.Fatalf("%s: clear: %v", what, err)
			}
		}
	}
}

// exceed opens a session from an address, and sends three prefixes and the end of the session at once.
func exceed(from string, ipv6 bool) error {
	dialer := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
	c, err := dialer.Dial("tcp", "127.0.0.1:179")
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(time.Second))

	message := func(kind byte, body ...byte) []byte {
		m := slices.Repeat([]byte{0xff}, 16)
		m = binary.BigEndian.AppendUint16(m, uint16(19+len(body)))
		return append(append(m, kind), body...)
	}
	const as, hold = 65010, 90
	capabilities := []byte{1, 4, 0, 1, 0, 1, 1, 4, 0, 2, 0, 1} // IPv4 and IPv6 unicast
	open := append([]byte{4, as >> 8, as & 0xff, 0, hold, 192, 0, 2, 2, byte(len(capabilities) + 2), 2, byte(len(capabilities))}, capabilities...)
	if _, err := c.Write(append(message(1, open...), message(4)...)); err != nil {
		return err
	}
	for _, want := range []byte{1, 4} { // the session is up after OPEN and KEEPALIVE
		header := make([]byte, 19)
		if _, err := io.ReadFull(c, header); err != nil {
			return err
		}
		if header[18] != want {
			return fmt.Errorf("got message %d, want %d", header[18], want)
		}
		if _, err := io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint16(header[16:]))-19); err != nil {
			return err
		}
	}

	attributes := []byte{0x40, 1, 1, 0, 0x40, 2, 4, 2, 1, as >> 8, as & 0xff} // origin and AS path
	var prefixes []byte
	if ipv6 {
		reach := append([]byte{0, 2, 1, 16}, net.ParseIP("2001:db8::2")...)
		reach = append(reach, 0, 48, 0x20, 1, 0xd, 0xb8, 0, 1, 48, 0x20, 1, 0xd, 0xb8, 0, 2, 48, 0x20, 1, 0xd, 0xb8, 0, 3)
		attributes = append(append(attributes, 0x80, 14, byte(len(reach))), reach...)
	} else {
		attributes = append(attributes, 0x40, 3, 4, 192, 0, 2, 2)
		prefixes = []byte{24, 198, 51, 100, 24, 203, 0, 113, 24, 192, 0, 2}
	}
	update := append([]byte{0, 0, 0, byte(len(attributes))}, attributes...)
	_, err = c.Write(append(message(2, append(update, prefixes...)...), message(3, 6, 2)...))
	return err
}
