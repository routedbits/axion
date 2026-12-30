package prefixlist

import (
	"slices"
	"testing"

	"github.com/routedbits/axion/internal/testutil"
)

func TestLookupAndFamily(t *testing.T) {
	c := testutil.Config(t, Schema(), `policy-options {
  prefix-list A { prefix [ 10.1.0.0/16 2001:db8::/32 10.0.0.0/8 ]; }
  prefix-list B { prefix [ 192.0.2.0/24 10.2.3.0/24 ]; } }`)
	all := Lookup(c, []string{"A", "B", "MISSING"})
	if len(all) != 5 {
		t.Fatalf("got %v", all)
	}
	if got := Family(all, true); !slices.Equal(got, Parse([]string{"10.0.0.0/8", "192.0.2.0/24"})) {
		t.Errorf("IPv4: %v", got)
	}
	if got := Family(all, false); !slices.Equal(got, Parse([]string{"2001:db8::/32"})) {
		t.Errorf("IPv6: %v", got)
	}
}
