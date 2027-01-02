package docs

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	manual "github.com/routedbits/axion/docs"
)

func TestSiteHasAllPages(t *testing.T) {
	b, err := os.ReadFile(root + "build/site/SUMMARY.md")
	if err != nil {
		t.Fatal(err)
	}
	before := 0 // where the page before it is
	for _, p := range manual.Pages() {
		link := "](" + p.Name + ".md)"
		if n := strings.Count(string(b), link); n != 1 {
			t.Errorf("%s.md is %d times in build/site/SUMMARY.md", p.Name, n)
		}
		at := strings.Index(string(b), link)
		if at < before || p.Group == "" {
			t.Errorf("docs.go and build/site/SUMMARY.md have %s in different places", p.Name)
		}
		before = at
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

var (
	themeID  = regexp.MustCompile(`mdbook-[a-z-]+`)
	themeURL = regexp.MustCompile(`url\("?(\.\./[^")]+)`)
)

// TestSiteTheme notices if mdBook has other names for what our theme changes, and files that the
// theme needs but the site lacks.
func TestSiteTheme(t *testing.T) {
	page, err := os.ReadFile(root + "out/site/bgp.html")
	if err != nil {
		t.Skip("needs make site")
	}
	files, err := filepath.Glob(root + "build/site/theme/*.[cj]s*")
	if err != nil || len(files) < 3 {
		t.Fatalf("themes %v, %v", files, err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range themeID.FindAllString(string(b), -1) {
			if !strings.Contains(string(page), `id="`+id+`"`) {
				t.Errorf("%s: pages have no %s", f, id)
			}
		}
		for _, m := range themeURL.FindAllStringSubmatch(string(b), -1) {
			if _, err := os.Stat(filepath.Join(root, "out/site/theme", m[1])); err != nil {
				t.Errorf("%s: %v", f, err)
			}
		}
	}
}

var redirect = regexp.MustCompile(`(?m)^"/([^"#]+)\.html(?:#([^"]+))?" = "([^"#]+)\.html(?:#([^"]+))?"$`)

// TestRedirects keeps addresses of the website working that others have linked to:
// a page or section that was renamed leads to one that exists.
func TestRedirects(t *testing.T) {
	b, err := os.ReadFile(root + "build/site/book.toml")
	if err != nil {
		t.Fatal(err)
	}
	pages := markdown(t)
	has := func(page, anchor string) bool {
		text, ok := pages[root+"docs/"+page+".md"]
		return ok && (anchor == "" || slices.ContainsFunc(sections(text), func(s section) bool { return s.anchor == anchor }))
	}
	_, list, _ := strings.Cut(string(b), "[output.html.redirect]\n")
	found := redirect.FindAllStringSubmatch(list, -1)
	if lines := strings.Count(strings.TrimSpace(list), "\n") + 1; len(found) != lines || lines < 100 {
		t.Errorf("understood %d of %d redirects", len(found), lines)
	}
	for _, m := range found {
		if !has(m[3], m[4]) {
			t.Errorf("%s leads nowhere", m[0])
		}
		if has(m[1], m[2]) {
			t.Errorf("%s hides a page or section that exists", m[0])
		}
	}
}
