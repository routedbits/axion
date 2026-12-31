package vrf

import (
	"strings"
	"testing"
)

func TestNameType(t *testing.T) {
	for _, name := range []string{"red", "MGMT", "Cust-A1", "x", "ABCDEFGHIJK"} {
		if got, err := NameType.Parse(name); err != nil || got != name {
			t.Errorf("%s: %q, %v", name, got, err)
		}
		if d := Device(name); len(d) > 15 || FromDevice(d) != name {
			t.Errorf("%s: device %s", name, d)
		}
	}
	for _, name := range []string{"", "1a", "-a", "a_b", "a.b", "a b", "ä", "ABCDEFGHIJKL", "a\n"} {
		if _, err := NameType.Parse(name); err == nil || !strings.Contains(err.Error(), "up to 11 letters") {
			t.Errorf("%q: %v", name, err)
		}
	}
}
