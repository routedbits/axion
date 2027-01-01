package cli

import (
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/bird"
)

// TestRPKIColumn: lists have the state of each route, but only if there is one.
func TestRPKIColumn(t *testing.T) {
	list := func(states ...string) []string {
		var b strings.Builder
		s := &Shell{Out: &b}
		var l []*bird.Route
		for _, state := range states {
			l = append(l, &bird.Route{Prefix: "192.0.2.0/24", Type: "unicast", Protocol: "BGP", NextHops: []string{"192.0.2.1 on eth0"}, LocalPref: "100", ASPath: "65001", Origin: "IGP", RPKI: state})
		}
		s.routes(l)
		return strings.Split(strings.TrimSpace(b.String()), "\n")
	}
	with := list("valid", "invalid", "")
	if len(with) != 4 || !strings.Contains(with[0], "RPKI     AS path") || !strings.Contains(with[1], "valid    65001 IGP") || !strings.Contains(with[2], "invalid  65001 IGP") || !strings.HasSuffix(with[3], " 65001 IGP") {
		t.Errorf("%s", strings.Join(with, "\n"))
	}
	if without := list("", ""); len(without) != 3 || strings.Contains(without[0], "RPKI") || !strings.HasSuffix(without[1], " 65001 IGP") {
		t.Errorf("%s", strings.Join(without, "\n"))
	}
}
