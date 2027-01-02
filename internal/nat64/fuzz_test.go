package nat64

import (
	"testing"

	"github.com/routedbits/axion/test/fuzz"
)

// FuzzTranslate sends anything through both programs. The kernel has proven that they end and
// stay within the packet; here it is whether what comes out is a packet that others accept.
func FuzzTranslate(f *testing.F) {
	k := loaded(f, 100)
	to4 := packet(client, server6, udp, segment(udp, "hello"))
	out, verdict := translate(f, k.to4, to4)
	if verdict != pass {
		f.Fatal("a good packet was dropped")
	}
	in := [4]byte(out[12:16])
	f.Add(to4)
	f.Add(out)
	f.Add(packet(client, server6, tcp, segment(tcp, "hello")))
	f.Add(packet(client, server6, icmp6, segment(128, "hello")))
	f.Add(packet(client, server6, icmp6, report(2, 0, 1400, packet(server6, client, tcp, segment(tcp, "text")))))
	f.Add(packet(client, server6, fragment, append([]byte{udp, 0, 0, 1, 0, 0, 0, 1}, segment(udp, "hello")...)))
	f.Fuzz(func(t *testing.T, p []byte) {
		fuzz.Limit(t)
		if len(p) < 20 || len(p) > 3000 || p[0]>>4 != 4 && p[0]>>4 != 6 {
			return // the kernel does not let them get here
		}
		program, version := k.to6, byte(6)
		if p[0]>>4 == 6 {
			if len(p) < 40 {
				return
			}
			program, version = k.to4, 4
			copy(p[24:36], server6.AsSlice()) // else nearly all would be dropped for the prefix
		} else {
			copy(p[16:20], in[:])
		}
		got, verdict := translate(t, program, p)
		if verdict != pass {
			return
		}
		minimum := 20
		if version == 6 {
			minimum = 40
		}
		if len(got) < minimum || got[0]>>4 != version {
			t.Fatalf("%x became %x", p, got)
		}
		length := int(got[2])<<8 | int(got[3])
		if version == 6 {
			length = 40 + (int(got[4])<<8 | int(got[5]))
		}
		if length > len(got) {
			t.Fatalf("%x became %x, which says that it is longer than it is", p, got)
		}
	})
}
