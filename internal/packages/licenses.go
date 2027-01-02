package packages

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Licenses are the license texts of packages, see build/licenses/packages.
type Licenses struct {
	dir      string
	packages map[string]terms
}

type terms struct {
	files         []string
	alpine, right string // what Alpine says, and what is right if that is not
}

// ReadLicenses reads a directory with texts and the file "packages".
func ReadLicenses(dir string) (*Licenses, error) {
	file := filepath.Join(dir, "packages")
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	l := &Licenses{dir, map[string]terms{}}
	for line := range strings.Lines(string(b)) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.SplitN(line, " ", 3)
		if len(f) != 3 || l.packages[f[0]].files != nil {
			return nil, fmt.Errorf("%s: cannot read %q", file, line)
		}
		alpine, right, _ := strings.Cut(f[2], "=")
		l.packages[f[0]] = terms{strings.Split(f[1], ","), alpine, right}
	}
	return l, nil
}

// License is the license of a package, also if Alpine does not name it.
func (l *Licenses) License(p Package) string {
	if t := l.packages[p.Name]; t.right != "" && t.alpine == p.License {
		return t.right
	}
	return p.License
}

func (l *Licenses) text(p Package) (terms, error) {
	t, ok := l.packages[p.Name]
	if !ok {
		return t, fmt.Errorf("%s has no license text, add it to %s", p.Name, l.dir)
	}
	if t.alpine != p.License {
		return t, fmt.Errorf("%s has the license %q now, not %q: see %s", p.Name, p.License, t.alpine, filepath.Join(l.dir, "packages"))
	}
	return t, nil
}

// Module is a part of a Go program with its license texts.
type Module struct {
	Name, Version string
	Texts         []string
}

var isLicense = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|patents)`)

// Modules finds what a program consists of, and the texts in the sources that it was
// built from. It runs in the directory of the program's source.
func Modules(ctx context.Context, program string) (out []Module, err error) {
	info, err := buildinfo.ReadFile(program)
	if err != nil {
		return nil, err
	}
	root, err := exec.CommandContext(ctx, "go", "env", "GOROOT").Output()
	if err != nil {
		return nil, err
	}
	add := func(name, version, dir string) error {
		m := Module{Name: name, Version: version}
		files, err := os.ReadDir(dir)
		if err != nil {
			return fmt.Errorf("source of the Go module %s: %w", name, err)
		}
		for _, f := range files {
			if !isLicense.MatchString(f.Name()) || f.IsDir() {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, f.Name()))
			if err != nil {
				return err
			}
			m.Texts = append(m.Texts, string(b))
		}
		if len(m.Texts) == 0 {
			return fmt.Errorf("the Go module %s has no license text", name)
		}
		out = append(out, m)
		return nil
	}
	if err := add("Go", info.GoVersion, strings.TrimSpace(string(root))); err != nil {
		return nil, err
	}
	for _, d := range info.Deps {
		if d.Replace != nil {
			d = d.Replace
		}
		dir, err := exec.CommandContext(ctx, "go", "list", "-m", "-f", "{{.Dir}}", d.Path).Output()
		if err != nil {
			return nil, fmt.Errorf("go list %s: %w", d.Path, err)
		}
		if err := add(d.Path, d.Version, strings.TrimSpace(string(dir))); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Write writes one file with the license of axion, what else there is and under
// which license, and each text once. It fails if a text is missing.
func (l *Licenses) Write(file, version string, p []Package, modules []Module) error {
	var list, texts bytes.Buffer
	var failed []error
	titles := map[string]string{} // by text
	add := func(title, text string) string {
		text = strings.TrimSpace(text)
		if titles[text] == "" {
			titles[text] = title
			fmt.Fprintf(&texts, "\n\n======== %s ========\n\n%s\n", title, text)
		}
		return titles[text]
	}
	fromFile := func(name string) string {
		b, err := os.ReadFile(filepath.Join(l.dir, name))
		if err != nil {
			failed = append(failed, err)
		}
		return add(name, string(b))
	}
	entry := func(name, version, license string, texts []string) {
		if license != "" {
			license += "; "
		}
		fmt.Fprintf(&list, "%s %s: %stext: %s\n", name, version, license, strings.Join(texts, ", "))
	}
	entry("axion", version, "GPL-3.0-or-later", []string{fromFile("GPL-3.0")})
	entry("axion programs for the kernel", version, "GPL-2.0-or-later", []string{fromFile("GPL-2.0")})
	p = slices.Clone(p)
	slices.SortStableFunc(p, func(a, b Package) int { return strings.Compare(a.Name, b.Name) })
	for _, p := range slices.CompactFunc(p, func(a, b Package) bool { return a.Name == b.Name && a.Version == b.Version }) {
		t, err := l.text(p)
		if err != nil {
			failed = append(failed, err)
			continue
		}
		var names []string
		for _, f := range t.files {
			names = append(names, fromFile(f))
		}
		entry(p.Name, p.Version, l.License(p), names)
	}
	for _, m := range modules {
		var names []string
		for i, text := range m.Texts {
			title := m.Name
			if i > 0 {
				title = fmt.Sprintf("%s (%d)", m.Name, i+1)
			}
			names = append(names, add(title, text))
		}
		entry(m.Name, m.Version, "", names)
	}
	if err := errors.Join(failed...); err != nil {
		return err
	}
	return os.WriteFile(file, slices.Concat([]byte(licensesHeader), list.Bytes(), texts.Bytes()), 0o644)
}

const licensesHeader = `axion, and the software of others in its images or that parts of them were made
with. The source of each release is in the file axion-<version>-sources.tar at
https://github.com/routedbits/axion/releases, next to the images.

`
