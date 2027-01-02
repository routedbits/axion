package vrrp

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/routedbits/axion/test/fuzz"
)

var (
	host4 = netip.MustParseAddr("192.0.2.1")
	host6 = netip.MustParseAddr("fe80::1")
)

func TestPacket(t *testing.T) {
	for _, tt := range []struct {
		from netip.Addr
		a    advertisement
	}{
		{host4, advertisement{id: 10, priority: 200, interval: time.Second, addresses: []netip.Addr{netip.MustParseAddr("192.0.2.254")}}},
		{host6, advertisement{id: 255, interval: maxInterval, addresses: []netip.Addr{netip.MustParseAddr("fe80::ff"), netip.MustParseAddr("2001:db8::1")}}},
	} {
		b := tt.a.bytes(tt.from)
		got, err := parse(append(b, 0, 0, 0), tt.from) // short frames are filled up
		if err != nil || !reflect.DeepEqual(got, tt.a) {
			t.Errorf("got %+v, %v", got, err)
		}
		for i := range b {
			c := append([]byte{}, b...)
			c[i] ^= 0x04
			if _, err := parse(c, tt.from); err == nil {
				t.Errorf("byte %d is wrong, and nobody notices", i)
			}
			if _, err := parse(b[:i], tt.from); !errors.Is(err, errPacket) {
				t.Errorf("%d bytes: %v", i, err)
			}
		}
	}
}

// TestChecksumWithoutPseudoHeader: RFC 9568 wants it for IPv4, and most send the other one.
func TestChecksumWithoutPseudoHeader(t *testing.T) {
	b, _ := hex.DecodeString("310ac80100640000c00002fe")
	c := ^sum(b, 0)
	b[6], b[7] = byte(c>>8), byte(c)
	if a, err := parse(b, host4); err != nil || a.priority != 200 || a.interval != time.Second {
		t.Errorf("%+v, %v", a, err)
	}
}

func TestOtherVersion(t *testing.T) {
	if _, err := parse([]byte{0x21, 10, 100, 1, 0, 1, 0, 0, 192, 0, 2, 1}, host4); !errors.Is(err, errVersion) {
		t.Error(err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(advertisement{id: 1, priority: 1, interval: time.Second, addresses: []netip.Addr{host4}}.bytes(host4), true)
	f.Add(advertisement{id: 1, priority: 1, interval: time.Second, addresses: []netip.Addr{host6}}.bytes(host6), false)
	f.Fuzz(func(t *testing.T, b []byte, v4 bool) {
		fuzz.Limit(t)
		from := host6
		if v4 {
			from = host4
		}
		a, err := parse(b, from)
		if err == nil && (a.id == 0 || a.interval <= 0 || a.interval > maxInterval || len(a.addresses) == 0 || len(a.addresses) > maxAddresses) {
			t.Errorf("%+v", a)
		}
	})
}
