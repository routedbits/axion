package packages

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/routedbits/axion/internal/engine"
)

// noSource has software whose makers give away no source, and whose license does
// not ask for one: programs for the processors of network cards.
var noSource = []string{"linux-firmware"}

// FindCommits enters the commits that packages were built from, which their files
// in a directory name.
func FindCommits(dir string, l []Package) error {
	for i := range l {
		c, err := commitOf(filepath.Join(dir, l[i].File()))
		if err != nil {
			return fmt.Errorf("%s: %w", l[i].File(), err)
		}
		l[i].Commit = c
	}
	return nil
}

func commitOf(file string) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	z, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	for r := tar.NewReader(z); ; {
		h, err := r.Next()
		if err != nil {
			return "", fmt.Errorf("no description: %w", err)
		}
		if h.Name != ".PKGINFO" {
			continue
		}
		b, err := io.ReadAll(r)
		if err != nil {
			return "", err
		}
		for line := range strings.Lines(string(b)) {
			if c, ok := strings.CutPrefix(line, "commit = "); ok {
				return strings.TrimSpace(c), nil
			}
		}
		return "", errors.New("it does not name the commit it was built from")
	}
}

// Installed reads the database of installed packages of a system, such as the base
// of the container image. What the lock does not know is from main.
func (l *Lock) Installed(file string) (out []Package, err error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	for block := range strings.SplitSeq(string(b), "\n\n") {
		v := map[string]string{}
		for line := range strings.Lines(block) {
			if name, value, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && v[name] == "" {
				v[name] = value
			}
		}
		if v["P"] == "" {
			continue
		}
		p := Package{Repository: "main", Name: v["P"], Version: v["V"], Origin: cmp.Or(v["o"], v["P"]), License: cmp.Or(v["L"], "unknown"), Commit: v["c"]}
		if i := slices.IndexFunc(l.Packages, func(x Package) bool { return x.Origin == p.Origin }); i >= 0 {
			p.Repository = l.Packages[i].Repository
		}
		out = append(out, p)
	}
	return out, nil
}

// Recipes is where Alpine keeps how it builds packages, and the files that this needs.
type Recipes struct {
	Archive   string // of the Git repository
	Distfiles string // the files of the authors, for this release
}

var (
	checksums = regexp.MustCompile(`(?s)\nsha512sums="(.*?)"`)
	isCommit  = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Fetch downloads what packages were built from: the recipes and patches of Alpine,
// and the files of the authors. Each source gets a directory below dir. What is
// there already is checked and kept. Recipes have no checksum: what protects them is the
// connection to Alpine's server and that their commit is in the package, which is locked. The file "list" in dir names those of this call.
func (r Recipes) Fetch(ctx context.Context, dir string, l []Package) error {
	seen := map[string]bool{}
	var list strings.Builder
	for _, p := range l {
		name := p.Origin + "-" + p.Version
		if seen[name] || slices.Contains(noSource, p.Origin) {
			continue
		}
		seen[name] = true
		if err := r.fetch(ctx, filepath.Join(dir, name), p); err != nil {
			return fmt.Errorf("source of %s: %w", name, err)
		}
		fmt.Fprintln(&list, name)
	}
	return engine.WriteFileAtomic(filepath.Join(dir, "list"), []byte(list.String()), 0o644)
}

func (r Recipes) fetch(ctx context.Context, dir string, p Package) error {
	if !isCommit.MatchString(p.Commit) {
		return fmt.Errorf("%q is not a commit", p.Commit)
	}
	recipe, err := os.ReadFile(filepath.Join(dir, "APKBUILD"))
	if err != nil {
		b, err := get(ctx, fmt.Sprintf("%s/%s/aports-%s.tar.gz?path=%s/%s", r.Archive, p.Commit, p.Commit, p.Repository, p.Origin))
		if err != nil {
			return err
		}
		if err := unpack(b, dir); err != nil {
			return err
		}
		if recipe, err = os.ReadFile(filepath.Join(dir, "APKBUILD")); err != nil {
			return err
		}
	}
	all := checksums.FindAllSubmatch(recipe, -1)
	if len(all) == 0 {
		return nil // the recipe is all there is
	}
	// A recipe is a shell script, in which the last one counts.
	for line := range strings.Lines(string(all[len(all)-1][1])) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 2 || f[1] != path.Base(f[1]) {
			return fmt.Errorf("cannot read the checksum %q", line)
		}
		file := filepath.Join(dir, f[1])
		b, err := os.ReadFile(file)
		missing := err != nil
		if missing {
			if b, err = get(ctx, r.Distfiles+"/"+f[1]); err != nil {
				return err
			}
		}
		if sum := sha512.Sum512(b); hex.EncodeToString(sum[:]) != f[0] {
			return fmt.Errorf("%s does not have the checksum in the recipe", file)
		}
		if missing {
			if err := engine.WriteFileAtomic(file, b, 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}

// unpack writes the files of an archive into one directory. A recipe has no others.
func unpack(b []byte, dir string) error {
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for r := tar.NewReader(z); ; {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if !filepath.IsLocal(h.Name) {
			return fmt.Errorf("the archive has a file outside of it: %q", h.Name)
		}
		b, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, path.Base(h.Name)), b, 0o644); err != nil {
			return err
		}
	}
}
