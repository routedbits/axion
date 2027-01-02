package fuzz

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestAllHaveALimit: without it, a parser that never ends goes unnoticed.
func TestAllHaveALimit(t *testing.T) {
	start := regexp.MustCompile(`\.Fuzz\(func\([^{]*\{\s*(.*)`)
	found := 0
	err := filepath.WalkDir("../../internal", func(file string, _ fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(file, "_test.go") {
			return err
		}
		b, err := os.ReadFile(file)
		for _, m := range start.FindAllStringSubmatch(string(b), -1) {
			found++
			if m[1] != "fuzz.Limit(t)" {
				t.Errorf("%s: a fuzz test does not start with fuzz.Limit(t)", file)
			}
		}
		return err
	})
	if err != nil || found == 0 {
		t.Fatal(found, err)
	}
}
