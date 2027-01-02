package nat64

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/testutil"
)

const (
	icmp4, tcp, udp, fragment, icmp6 = 1, 6, 17, 44, 58

	pass = 0 // TC_ACT_OK
	shot = 2
)

var (
	client   = netip.MustParseAddr("2001:db8:10::5")
	other    = netip.MustParseAddr("2001:db8:10::6")
	onTheWay = netip.MustParseAddr("2001:db8:99::1")
	server   = netip.MustParseAddr("192.0.2.33")
	server6  = netip.MustParseAddr("64:ff9b::192.0.2.33")
	hop      = netip.MustParseAddr("198.51.100.1")
	hop6     = netip.MustParseAddr("64:ff9b::198.51.100.1")
)

func loaded(t testing.TB, clients int) *kernel {
	t.Helper()
	k, err := load(Options{Prefix: netip.MustParsePrefix("64:ff9b::/96"), Clients: clients, Share: clients})
	if errors.Is(err, errRights) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k.close() })
	return k
}

// translate passes a packet through a program of the kernel, as if it had arrived.
func translate(t testing.TB, program int, packet []byte) (out []byte, verdict int) {
	t.Helper()
	kind := uint16(0x0800)
	if packet[0]>>4 == 6 {
		kind = 0x86dd
	}
	frame := append(binary.BigEndian.AppendUint16(make([]byte, 12), kind), packet...)
	back := make([]byte, len(frame)+200)
	a := struct {
		program, verdict, size, sizeBack uint32
		data, back                       unsafe.Pointer
		_                                [48]byte
	}{program: uint32(program), size: uint32(len(frame)), sizeBack: uint32(len(back)), data: unsafe.Pointer(&frame[0]), back: unsafe.Pointer(&back[0])}
	if _, err := bpf(unix.BPF_PROG_TEST_RUN, unsafe.Pointer(&a), unsafe.Sizeof(a)); err != nil {
		t.Fatal(err)
	}
	return back[14:a.sizeBack], int(a.verdict)
}

// passes does the same with one that has to be translated.
func passes(t *testing.T, program int, packet []byte) []byte {
	t.Helper()
	out, verdict := translate(t, program, packet)
	if verdict != pass {
		t.Fatalf("dropped: %x", packet)
	}
	return out
}

// whole tells what is wrong with a packet, from outside: lengths and checksums.
func whole(p []byte) error {
	var pseudo, payload []byte
	var protocol byte
	length := func() int { return int(binary.BigEndian.Uint16(pseudo[len(pseudo)-2:])) }
	if p[0]>>4 == 4 {
		if testutil.Checksum(p[:20]) != 0 {
			return errors.New("IPv4 header checksum")
		}
		if int(binary.BigEndian.Uint16(p[2:])) != len(p) {
			return errors.New("IPv4 length")
		}
		protocol, payload = p[9], p[20:]
		if binary.BigEndian.Uint16(p[6:])&0x3fff != 0 {
			return nil // a fragment alone cannot be checked
		}
		if protocol != icmp4 {
			pseudo = append(append([]byte{}, p[12:20]...), 0, protocol)
			pseudo = binary.BigEndian.AppendUint16(pseudo, uint16(len(payload)))
		}
	} else {
		if int(binary.BigEndian.Uint16(p[4:])) != len(p)-40 {
			return errors.New("IPv6 length")
		}
		protocol, payload = p[6], p[40:]
		if protocol == fragment {
			return nil
		}
		pseudo = append(append([]byte{}, p[8:40]...), 0, protocol)
		pseudo = binary.BigEndian.AppendUint16(pseudo, uint16(len(payload)))
	}
	if protocol == udp && p[0]>>4 == 4 && payload[6] == 0 && payload[7] == 0 {
		return nil
	}
	if pseudo != nil && length() != len(payload) {
		return errors.New("length")
	}
	if testutil.Checksum(append(pseudo, payload...)) != 0 {
		return errors.New("checksum of the payload")
	}
	return nil
}

// packet builds one with all lengths and checksums.
func packet(from, to netip.Addr, protocol byte, payload []byte) []byte {
	payload = append([]byte{}, payload...)
	addresses := append(from.AsSlice(), to.AsSlice()...)
	pseudo := binary.BigEndian.AppendUint16(append(append([]byte{}, addresses...), 0, protocol), uint16(len(payload)))
	at := map[byte]int{icmp4: 2, icmp6: 2, tcp: 16, udp: 6}[protocol]
	if protocol == icmp4 {
		pseudo = nil
	}
	if at > 0 {
		binary.BigEndian.PutUint16(payload[at:], 0)
		binary.BigEndian.PutUint16(payload[at:], testutil.Checksum(append(pseudo, payload...)))
	}
	if from.Is4() {
		ip := binary.BigEndian.AppendUint16([]byte{0x45, 0x2e}, uint16(20+len(payload)))
		ip = append(ip, 0x12, 0x34, 0x40, 0, 57, protocol, 0, 0)
		ip = append(ip, addresses...)
		binary.BigEndian.PutUint16(ip[10:], testutil.Checksum(ip))
		return append(ip, payload...)
	}
	ip := binary.BigEndian.AppendUint16([]byte{0x62, 0xe1, 0x23, 0x45}, uint16(len(payload)))
	ip = append(ip, protocol, 57)
	return append(append(ip, addresses...), payload...)
}

// segment is the payload of a packet, with ports and text.
func segment(protocol byte, text string) []byte {
	b := []byte{0x9c, 0x40, 0x01, 0xbb} // 40000 to 443
	switch protocol {
	case tcp:
		b = append(b, 1, 2, 3, 4, 5, 6, 7, 8, 0x50, 0x10, 0xff, 0xff, 0, 0, 0, 0)
	case udp:
		b = append(binary.BigEndian.AppendUint16(b, uint16(8+len(text))), 0, 0)
	default:
		b = []byte{protocol, 0, 0, 0, 0x77, 0x88, 0, 9} // the type of an echo
	}
	return append(b, text...)
}

// inside is the address that the program has given to the client.
func inside(t *testing.T, k *kernel, a netip.Addr) netip.Addr {
	t.Helper()
	p := passes(t, k.to4, packet(a, server6, udp, segment(udp, "hello")))
	from := netip.AddrFrom4([4]byte(p[12:16]))
	if !Inside.Contains(from) {
		t.Fatalf("the client has the address %s", from)
	}
	return from
}

func TestBothDirections(t *testing.T) {
	k := loaded(t, 100)
	in := inside(t, k, client)
	if again, next := inside(t, k, client), inside(t, k, other); again != in || next == in {
		t.Fatalf("%s, then %s, and the other client %s", in, again, next)
	}
	for _, text := range []string{"", "odd", "some text", string(make([]byte, 1400))} {
		for _, x := range []struct {
			from6, from4 byte
			six, four    []byte
		}{
			{tcp, tcp, segment(tcp, text), segment(tcp, text)},
			{udp, udp, segment(udp, text), segment(udp, text)},
			{icmp6, icmp4, segment(128, text), segment(8, text)},
			{icmp6, icmp4, segment(129, text), segment(0, text)},
		} {
			got := passes(t, k.to4, packet(client, server6, x.from6, x.six))
			want := packet(in, server, x.from4, x.four)
			if len(want) <= 1260 {
				copy(want[4:8], []byte{got[4], got[5], 0, 0}) // may be fragmented, so it has a number
			} else {
				copy(want[4:6], []byte{0, 0})
			}
			copy(want[10:12], got[10:12])
			if err := whole(got); err != nil || !bytes.Equal(got, want) {
				t.Errorf("to IPv4, protocol %d: %v\n got %x\nwant %x", x.from4, err, got, want)
			}
			got = passes(t, k.to6, packet(server, in, x.from4, x.four))
			want = packet(server6, client, x.from6, x.six)
			copy(want[1:4], []byte{0xe0, 0, 0}) // no flow label
			if err := whole(got); err != nil || !bytes.Equal(got, want) {
				t.Errorf("to IPv6, protocol %d: %v\n got %x\nwant %x", x.from6, err, got, want)
			}
		}
	}
}

// TestNoChecksum: in IPv4, UDP does without.
func TestNoChecksum(t *testing.T) {
	k := loaded(t, 100)
	in := inside(t, k, client)
	for _, n := range []int{0, 1, 247, 248, 249, 503, 504, 505, 1000, 1400, 3000, 3500} {
		p := packet(server, in, udp, segment(udp, string(bytes.Repeat([]byte("a"), n))))
		want := p[26:28]
		sum := [2]byte(want)
		copy(want, []byte{0, 0})
		got := passes(t, k.to6, p)
		if err := whole(got); err != nil {
			t.Errorf("%d bytes: %v, had %x", n, err, sum)
		}
	}
}

func TestFragments(t *testing.T) {
	k := loaded(t, 100)
	in := inside(t, k, client)
	payload := packet(client, server6, udp, segment(udp, string(bytes.Repeat([]byte("x"), 2000))))[40:]
	var joined []byte
	for _, f := range []struct{ from, to, more int }{{0, 1200, 1}, {1200, len(payload), 0}} {
		part := append([]byte{udp, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd}, payload[f.from:f.to]...)
		binary.BigEndian.PutUint16(part[2:], uint16(f.from|f.more))
		got := passes(t, k.to4, packet(client, server6, fragment, part))
		if err := whole(got); err != nil {
			t.Error(err)
		}
		if flags := int(binary.BigEndian.Uint16(got[6:])); flags != f.from/8|f.more<<13 || got[4] != 0xcc || got[5] != 0xdd || got[9] != udp {
			t.Errorf("fragment at %d became %x", f.from, got[:20])
		}
		joined = append(joined, got[20:]...)
	}
	if err := whole(packetAs(in, server, udp, joined)); err != nil {
		t.Errorf("together: %v", err)
	}
	joined = nil
	payload = packet(server, in, udp, segment(udp, string(bytes.Repeat([]byte("y"), 2000))))[20:]
	for _, f := range []struct{ from, to, more int }{{0, 1200, 1}, {1200, len(payload), 0}} {
		p := packet(server, in, 0, payload[f.from:f.to])
		p[9] = udp
		binary.BigEndian.PutUint16(p[6:], uint16(f.from/8|f.more<<13))
		copy(p[10:], []byte{0, 0})
		binary.BigEndian.PutUint16(p[10:], testutil.Checksum(p[:20]))
		got := passes(t, k.to6, p)
		if err := whole(got); err != nil {
			t.Error(err)
		}
		if want := binary.BigEndian.AppendUint16([]byte{udp, 0}, uint16(f.from|f.more)); got[6] != fragment || !bytes.Equal(got[40:48], append(want, 0, 0, 0x12, 0x34)) {
			t.Errorf("fragment at %d became %x", f.from, got[:48])
		}
		joined = append(joined, got[48:]...)
	}
	if err := whole(packetAs(server6, client, udp, joined)); err != nil {
		t.Errorf("together: %v", err)
	}
}

// packetAs is a packet with the checksum that the payload already has.
func packetAs(from, to netip.Addr, protocol byte, payload []byte) []byte {
	p := packet(from, to, 0, payload)
	if from.Is4() {
		p[9] = protocol
		copy(p[10:], []byte{0, 0})
		binary.BigEndian.PutUint16(p[10:], testutil.Checksum(p[:20]))
	} else {
		p[6] = protocol
	}
	return p
}

// report is an ICMP message about a packet.
func report(kind, code byte, value uint32, about []byte) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{kind, code, 0, 0}, value), about...)
}

func TestErrors(t *testing.T) {
	k := loaded(t, 100)
	in := inside(t, k, client)
	sent4, sent6 := packet(in, server, tcp, segment(tcp, "text")), packet(client, server6, tcp, segment(tcp, "text"))
	ping4, ping6 := packet(in, server, icmp4, segment(8, "text")), packet(client, server6, icmp6, segment(128, "text"))
	for _, x := range []struct {
		name        string
		four, about []byte
		six         []byte
		kind        byte
		code        byte
		value       uint32
	}{
		{"too big", report(3, 4, 1400, sent4), sent4, sent6, 2, 0, 1420},
		{"too big, without saying how large it may be", report(3, 4, 0, sent4), sent4, sent6, 2, 0, 1280},
		{"host unreachable", report(3, 1, 0, sent4), sent4, sent6, 1, 0, 0},
		{"port unreachable", report(3, 3, 0, sent4), sent4, sent6, 1, 4, 0},
		{"protocol unreachable", report(3, 2, 0, sent4), sent4, sent6, 4, 1, 6},
		{"prohibited", report(3, 13, 0, sent4), sent4, sent6, 1, 1, 0},
		{"time exceeded", report(11, 0, 0, sent4), sent4, sent6, 3, 0, 0},
		{"time exceeded for a ping", report(11, 0, 0, ping4), ping4, ping6, 3, 0, 0},
		{"with something behind it", report(11, 0, 17<<16, sent4), sent4, sent6, 3, 0, 0},
	} {
		got := passes(t, k.to6, packet(hop, in, icmp4, x.four))
		if err := whole(got); err != nil {
			t.Errorf("%s: %v", x.name, err)
		}
		about := append([]byte{}, x.six...)
		copy(about[1:4], []byte{0xe0, 0, 0})
		want := packet(hop6, client, icmp6, report(x.kind, x.code, x.value, about))
		// The checksum inside of the packet inside stays that of IPv4. Nobody looks at it.
		for _, p := range [][]byte{got, want} {
			for _, at := range []int{42, 90, 104} {
				if at < len(p) {
					copy(p[at:], []byte{0, 0})
				}
			}
		}
		if !bytes.Equal(got[8:], want[8:]) {
			t.Errorf("%s:\n got %x\nwant %x", x.name, got, want)
		}
	}
	answer4, answer6 := packet(server, in, tcp, segment(tcp, "text")), packet(server6, client, tcp, segment(tcp, "text"))
	for _, x := range []struct {
		name       string
		from       netip.Addr
		six        []byte
		source     netip.Addr
		kind, code byte
		value      uint32
	}{
		{"too big", onTheWay, report(2, 0, 1400, answer6), Inside.Addr().Next(), 3, 4, 1372},
		{"less than IPv6 allows", onTheWay, report(2, 0, 100, answer6), Inside.Addr().Next(), 3, 4, 1252},
		{"more than IPv4 can say", onTheWay, report(2, 0, 1<<30, answer6), Inside.Addr().Next(), 3, 4, 65507},
		{"port unreachable", client, report(1, 4, 0, answer6), in, 3, 3, 0},
		{"no route", onTheWay, report(1, 0, 0, answer6), Inside.Addr().Next(), 3, 1, 0},
		{"prohibited", onTheWay, report(1, 1, 0, answer6), Inside.Addr().Next(), 3, 10, 0},
		{"time exceeded", onTheWay, report(3, 0, 0, answer6), Inside.Addr().Next(), 11, 0, 0},
	} {
		got := passes(t, k.to4, packet(x.from, server6, icmp6, x.six))
		if err := whole(got); err != nil {
			t.Errorf("%s: %v", x.name, err)
		}
		want := packet(x.source, server, icmp4, report(x.kind, x.code, x.value, answer4))
		if !bytes.Equal(got[12:22], want[12:22]) || !bytes.Equal(got[24:32], want[24:32]) || !bytes.Equal(got[40:64], want[40:64]) {
			t.Errorf("%s:\n got %x\nwant %x", x.name, got, want)
		}
	}
}

func TestRefuses(t *testing.T) {
	k := loaded(t, 2)
	in := inside(t, k, client)
	elsewhere := netip.MustParseAddr("64:ff9a::192.0.2.33")
	reflected := netip.MustParseAddr("64:ff9b::198.51.100.7")
	about := packet(server6, client, udp, segment(udp, ""))
	options := packet(server, in, udp, segment(udp, "text"))
	options[0] = 0x46
	for name, x := range map[string]struct {
		program int
		packet  []byte
	}{
		"another prefix":   {k.to4, packet(client, elsewhere, udp, segment(udp, ""))},
		"another protocol": {k.to4, packet(client, server6, 47, segment(udp, ""))},
		"from an address that stands for an IPv4 one": {k.to4, packet(reflected, server6, udp, segment(udp, ""))},
		"an error from such an address":               {k.to4, packet(reflected, server6, icmp6, report(1, 4, 0, about))},
		"an error to another host than the sender":    {k.to4, packet(client, reflected, icmp6, report(1, 4, 0, about))},
		"neighbor discovery":                          {k.to4, packet(client, server6, icmp6, segment(135, ""))},
		"an error about nothing":                      {k.to4, packet(client, server6, icmp6, report(1, 4, 0, nil))},
		"an error about a stranger":                   {k.to4, packet(client, server6, icmp6, report(1, 4, 0, packet(server6, onTheWay, udp, segment(udp, ""))))},
		"an error about another prefix":               {k.to4, packet(client, server6, icmp6, report(1, 4, 0, packet(elsewhere, client, udp, segment(udp, ""))))},
		"a client that does not exist":                {k.to6, packet(server, netip.MustParseAddr("241.2.3.4"), udp, segment(udp, ""))},
		"options":                                     {k.to6, options},
		"an IPv4 error about another client":          {k.to6, packet(hop, in, icmp4, report(3, 1, 0, packet(server, hop, udp, segment(udp, ""))))},
		"an IPv4 error about less than itself":        {k.to6, packet(hop, in, icmp4, report(3, 1, 0, []byte{0x45, 0}))},
	} {
		if out, verdict := translate(t, x.program, x.packet); verdict != shot {
			t.Errorf("%s: became %x", name, out)
		}
	}
	inside(t, k, other)
	if _, verdict := translate(t, k.to4, packet(onTheWay, server6, udp, segment(udp, ""))); verdict != shot {
		t.Error("there is a client too many")
	}
	if got := inside(t, k, client); got != in {
		t.Errorf("the first client has another address, %s", got)
	}
}

// TestShare: the hosts of one network cannot keep those of others out.
func TestShare(t *testing.T) {
	k, err := load(Options{Prefix: WellKnown, Clients: 10, Share: 3})
	if errors.Is(err, errRights) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	p := &Programs{kernel: k, options: Options{Prefix: WellKnown, Clients: 10, Share: 3}}
	defer func() { _ = p.Stop() }()
	from := func(a string) bool {
		t.Helper()
		_, verdict := translate(t, k.to4, packet(netip.MustParseAddr(a), server6, udp, segment(udp, "")))
		return verdict == pass
	}
	for i, a := range []string{"2001:db8:1::1", "2001:db8:1::2", "2001:db8:1::3"} {
		for range 2 { // the second packet is not another client
			if !from(a) {
				t.Errorf("client %d was refused", i+1)
			}
		}
	}
	for i := range 50 {
		if from(netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 0, 1, 15: byte(10 + i)}).String()) {
			t.Fatal("one network has more than its share")
		}
	}
	if !from("2001:db8:2::1") || !from("2001:db8:1::1") {
		t.Error("others were refused")
	}
	s, err := p.Forget(Patience)
	if err != nil || s.Clients != 4 || s.Largest != 3 || s.Share != 3 || s.Crowded != 50 || s.Full != 0 {
		t.Errorf("%+v, %v", s, err)
	}
	// Those that are forgotten make room in their network.
	in := netip.MustParseAddr("2001:db8:1::2").As16()
	if err := k.remove(mapClients, in[:]); err != nil {
		t.Fatal(err)
	}
	l, err := k.list()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range l {
		if c.Address == netip.AddrFrom16(in) {
			a := c.Inside.As4()
			if err := k.remove(mapHosts, a[:]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := p.Forget(Patience); err != nil {
		t.Fatal(err)
	}
	if !from("2001:db8:1::4") || from("2001:db8:1::5") {
		t.Error("the share is not free again, or too much of it")
	}
}

// TestFull: a network that may have all clients is not blamed if there is no room for more.
func TestFull(t *testing.T) {
	k := loaded(t, 1)
	inside(t, k, client)
	if _, verdict := translate(t, k.to4, packet(netip.MustParseAddr("2001:db8:10::99"), server6, udp, segment(udp, ""))); verdict == pass {
		t.Error("a second client has passed")
	}
	p := &Programs{kernel: k, options: Options{Prefix: WellKnown, Clients: 1, Share: 1}}
	if s, err := p.Forget(Patience); err != nil || s.Full != 1 || s.Crowded != 0 {
		t.Errorf("%+v, %v", s, err)
	}
}
