package cli

import (
	"strings"
	"testing"
)

func TestClearNeighbors(t *testing.T) {
	r := newRig(t)
	for line, want := range map[string]string{
		"clear neighbors 192.0.2.2":            "Neighbors cleared: 1",
		"clear neighbors interface eth0":       "Neighbors cleared: 1",
		"clear neighbors 192.0.2.3":            "there is no neighbor 192.0.2.3",
		"clear neighbors interface eth9":       "there is no interface eth9",
		"clear neighbors 192.0.2.2 vrf nobody": "nobody",
		"help show bgp neighbor":               "detail",
		"clear neighbors nobody":               "nobody is not an address",
		"clear neighbors vrf red":              "usage: clear neighbors",
		"clear neighbors 192.0.2.2 interface":  "needs a value",
		"clear neighbors 192.0.2.2 192.0.2.3":  "unexpected argument",
	} {
		r.out.Reset()
		got := ""
		if err := r.Run(t.Context(), line); err != nil {
			got = err.Error()
		}
		if got += r.out.String(); !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
}
