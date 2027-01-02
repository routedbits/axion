package dhcprelay

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/routedbits/axion/test/fuzz"
)

var (
	gateway  = netip.MustParseAddr("10.1.0.1")
	network  = netip.MustParseAddr("10.2.0.1")
	link     = netip.MustParseAddr("2001:db8:1::1")
	client   = netip.MustParseAddr("fe80::c")
	discover = message4(bootRequest, []byte{53, 1, 1})
	solicit  = []byte{1, 1, 2, 3, 0, 8, 0, 2, 0, 0}
)

func message4(op byte, options []byte) []byte {
	h := make([]byte, offOptions)
	h[0] = op
	copy(h[offOptions-4:], cookie)
	return build4(h, options)
}

func TestRequest4(t *testing.T) {
	out, err := request4(discover, "eth1", gateway, network)
	if err != nil || out[offHops] != 1 || !bytes.Equal(out[offGateway:offGateway+4], gateway.AsSlice()) {
		t.Fatalf("% x, %v", out, err)
	}
	want := []byte{53, 1, 1, 82, 12, 1, 4, 'e', 't', 'h', '1', 5, 4, 10, 2, 0, 1, 255}
	if got := out[offOptions : offOptions+len(want)]; !bytes.Equal(got, want) {
		t.Errorf("options % x, want % x", got, want)
	}
	if discover[offHops] != 0 {
		t.Error("the message of the host was changed")
	}

	hops := bytes.Clone(discover)
	hops[offHops] = maxHops
	relayed := bytes.Clone(discover)
	relayed[offGateway] = 10
	for name, b := range map[string][]byte{
		"empty": nil, "short": discover[:100], "answer": message4(bootReply, nil), "another relay": relayed,
		"with relay information": message4(bootRequest, []byte{82, 2, 1, 0}),
		"lease query":            message4(bootRequest, []byte{53, 1, 10}),
		"lease query twice":      message4(bootRequest, []byte{53, 1, 10, 53, 1, 10}),
		"two kinds":              message4(bootRequest, []byte{53, 1, 1, 53, 1, 10}),
		"long kind":              message4(bootRequest, []byte{53, 2, 10, 0}),
		"empty kind":             message4(bootRequest, []byte{53, 0}),
		"empty relay option":     message4(bootRequest, []byte{53, 1, 1, 82, 0}),
		"kind elsewhere":         message4(bootRequest, []byte{52, 1, 3}),
		"many hops":              hops,
		"no end":                 discover[:offOptions+3],
		"option too long":        append(bytes.Clone(discover[:offOptions]), 53, 9, 1),
		"too large":              message4(bootRequest, bytes.Repeat([]byte{0xe0, 1, 1}, 600)),
	} {
		if out, err := request4(b, "eth1", gateway, network); err == nil {
			t.Errorf("%s: accepted: % x", name, out)
		}
	}
}

func TestReply4(t *testing.T) {
	b := message4(bootReply, []byte{53, 1, 2, 82, 6, 1, 4, 'e', 't', 'h', '1', 51, 1, 9})
	copy(b[offGateway:], gateway.AsSlice())
	out, circuit, to, err := reply4(b)
	if err != nil || circuit != "eth1" || to != gateway || !bytes.Equal(out[offOptions:offOptions+7], []byte{53, 1, 2, 51, 1, 9, 255}) {
		t.Errorf("%q %v % x, %v", circuit, to, out, err)
	}
	if _, _, _, err := reply4(discover); err == nil {
		t.Error("a request is no answer")
	}
	for name, o := range map[string][]byte{"lease of another": {53, 1, 13}, "twice": {53, 1, 13, 53, 1, 13}, "elsewhere": {52, 1, 1}} {
		if _, _, _, err := reply4(message4(bootReply, o)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, _, _, err := reply4(message4(bootReply, nil)); err != nil {
		t.Errorf("BOOTP: %v", err)
	}
}

func TestMessages6(t *testing.T) {
	out, err := request6(solicit, "eth1", link, client.WithZone("eth1"))
	if err != nil {
		t.Fatal(err)
	}
	back := bytes.Clone(out)
	back[0] = relayReply
	if _, _, _, _, err := reply6(back); err == nil {
		t.Error("a host must not get a request")
	}
	back[bytes.Index(back, solicit)] = 2
	got, circuit, on, to, err := reply6(back)
	if err != nil || circuit != "eth1" || to != client || on != link || len(got) != len(solicit) {
		t.Errorf("% x %q %v, %v", got, circuit, to, err)
	}
	for name, b := range map[string][]byte{"empty": nil, "cut": back[:len(back)-1], "request": out, "header": back[:offRelayed]} {
		if _, _, _, _, err := reply6(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	about := bytes.Clone(back)
	about[bytes.Index(about, got)] = 15
	if _, _, _, _, err := reply6(about); err == nil {
		t.Error("a host must not get the leases of others")
	}
	if _, err := request6(out, "eth1", link, client); err == nil {
		t.Error("accepted another relay")
	}
	if _, err := request6([]byte{14, 1, 2, 3}, "eth1", link, client); err == nil {
		t.Error("accepted a question for the leases of others")
	}
	if _, err := request6(solicit, "eth1", link, link); err == nil {
		t.Error("accepted a host that is not on the cable")
	}
}

// FuzzMessages: whatever arrives is refused or makes a message that is valid again.
func FuzzMessages(f *testing.F) {
	six, _ := request6(solicit, "eth1", link, client)
	for _, b := range [][]byte{discover, solicit, six, message4(bootReply, []byte{82, 3, 1, 9, 0})} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		fuzz.Limit(t)
		if out, err := request4(b, "eth1", gateway, network); err == nil {
			if _, info, err := options4(out, optRelay); err != nil || len(info) == 0 {
				t.Errorf("% x, %v", out, err)
			}
		}
		if out, _, _, err := reply4(b); err == nil {
			if _, info, err := options4(out, optRelay); err != nil || info != nil {
				t.Errorf("% x, %v", out, err)
			}
		}
		_, _ = request6(b, "eth1", link, client)
		_, _, _, _, _ = reply6(b)
	})
}
