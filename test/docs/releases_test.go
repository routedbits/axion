package docs

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestReleaseNotes: build/release.sh finds the notes of a version by its heading.
func TestReleaseNotes(t *testing.T) {
	b, err := os.ReadFile("../../docs/releases.md")
	if err != nil {
		t.Fatal(err)
	}
	heading := regexp.MustCompile(`^## (\d+)\.(\d+)\.(\d+) \((\d{4}-\d\d-\d\d)\)$`)
	number := func(m []string) (n int) {
		for _, x := range m[1:4] {
			i, err := strconv.Atoi(x)
			if err != nil || i > 999 {
				t.Fatalf("version %v", m)
			}
			n = n*1000 + i
		}
		return n
	}
	last, date, found := 1<<62, "9999", 0
	for i, l := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(l, "## ") || l == "## Next" && found == 0 {
			continue
		}
		m := heading.FindStringSubmatch(l)
		if m == nil {
			t.Errorf("line %d: %q is neither \"## 1.2.3 (2026-12-30)\" nor, at first, \"## Next\"", i+1, l)
			continue
		}
		if _, err := time.Parse(time.DateOnly, m[4]); err != nil {
			t.Errorf("line %d: %v", i+1, err)
		}
		if n := number(m); n >= last || m[4] > date {
			t.Errorf("line %d: %q is newer than the one above", i+1, l)
		} else {
			last, date = n, m[4]
		}
		found++
	}
	if found == 0 {
		t.Error("no version")
	}
}
