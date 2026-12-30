package cli

import (
	"slices"
	"testing"
)

func TestKeysOfTerminals(t *testing.T) {
	for typed, want := range map[string][]string{
		"\x1b[A":         {keyUp},
		"\x1bOB":         {keyDown},
		"\x1b[5~\x1b[6~": {keyPageUp, keyPageDown},
		"\x1b[1~\x1b[4~": {keyHome, keyEnd},
		"\x1b[Hq":        {keyHome, "q"},
		"\x1bq":          {"q"},
		"\x1b\x1b[Bq":    {keyDown, "q"},
	} {
		var k keyReader
		var got []string
		for _, b := range []byte(typed) {
			if key := k.next(b); key != "" {
				got = append(got, key)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q: got %q, want %q", typed, got, want)
		}
	}
}

// TestSearchForInvalidText: a terminal with another character set must not end
// the session.
func TestSearchForInvalidText(t *testing.T) {
	v := &viewer{s: &Shell{}, query: "\xe4"}
	_ = v.mark("login of J\uFFFDrg failed")
}
