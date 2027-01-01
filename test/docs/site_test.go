package docs

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	manual "github.com/routedbits/axion/docs"
)

func TestSiteHasAllPages(t *testing.T) {
	b, err := os.ReadFile(root + "build/site/SUMMARY.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range manual.Pages() {
		if n := strings.Count(string(b), "]("+p.Name+".md)"); n != 1 {
			t.Errorf("%s.md is %d times in build/site/SUMMARY.md", p.Name, n)
		}
	}
}

var (
	siteLink = regexp.MustCompile(`(?:<link[^>]*href|href|src)="([^"]+)"`)
	siteID   = regexp.MustCompile(`\bid="([^"]+)"`)
)

// TestSiteLinks follows the links in what "make site" has built. The names of
// sections could differ from those on GitHub. And pages may not load scripts,
// pictures or styles from other servers.
func TestSiteLinks(t *testing.T) {
	site := root + "out/site"
	if _, err := os.Stat(site); err != nil {
		t.Skip("needs make site")
	}
	pages, ids := map[string]string{}, map[string]bool{}
	err := filepath.WalkDir(site, func(path string, _ fs.DirEntry, err error) error {
		if err != nil || filepath.Ext(path) != ".html" {
			return err
		}
		b, err := os.ReadFile(path)
		pages[path] = string(b)
		for _, m := range siteID.FindAllStringSubmatch(string(b), -1) {
			ids[path+"#"+m[1]] = true
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for path, text := range pages {
		if name := filepath.Base(path); name == "404.html" || name == "toc.html" {
			continue // their links start elsewhere
		}
		for _, m := range siteLink.FindAllStringSubmatch(text, -1) {
			if strings.Contains(m[1], ":") {
				if strings.HasPrefix(m[0], "src") || strings.HasPrefix(m[0], "<link") {
					t.Errorf("%s loads %s", path, m[1])
				}
				continue
			}
			file, section, _ := strings.Cut(m[1], "#")
			target := path
			if file != "" {
				target = filepath.Join(filepath.Dir(path), file)
			}
			if _, err := os.Stat(target); err != nil || section != "" && !ids[target+"#"+section] {
				t.Errorf("%s: %s leads nowhere", path, m[1])
			}
		}
	}
}
