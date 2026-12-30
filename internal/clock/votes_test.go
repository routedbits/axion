package clock

import (
	"strings"
	"testing"
	"time"
)

// Whoever controls one name must not get more votes by more addresses.
func TestOneVoteForEachName(t *testing.T) {
	source := func(name, address string, offset time.Duration) Source {
		return Source{Name: name, Address: address, Offset: offset, distance: 10 * time.Millisecond}
	}
	a, b := source("a", "192.0.2.1", 0), source("b", "192.0.2.2", time.Millisecond)
	var evil []Source
	for _, x := range []string{"1", "2", "3", "4"} {
		evil = append(evil, source("evil", "198.51.100."+x, time.Hour))
	}
	if s, err := choose(append([]Source{a, b}, evil...)); err != nil || s.Name == "evil" {
		t.Errorf("chose %+v, %v", s, err)
	}
	if _, err := choose(append([]Source{a}, evil...)); err == nil || !strings.Contains(err.Error(), "only 1 of 2") {
		t.Errorf("err = %v", err)
	}
	// Of a single name, the addresses decide.
	pool := append([]Source{source("evil", "198.51.100.9", 0)}, evil...)
	if s, err := choose(pool); err != nil || s.Offset != time.Hour {
		t.Errorf("chose %+v, %v", s, err)
	}
	// Different addresses of one name can say different things.
	if s, err := choose([]Source{a, source("a", "192.0.2.9", time.Hour), b}); err != nil || s.Offset > time.Millisecond {
		t.Errorf("chose %+v, %v", s, err)
	}
}
