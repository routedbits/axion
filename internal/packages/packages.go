// Package packages keeps track of the software of others that goes into the
// images: which exact versions, whether there are newer ones, and which known
// vulnerabilities they have. It is used at build time.
package packages

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/engine"
)

// Package is an Alpine package with an exact version.
type Package struct {
	Set        string // what it is for, see build/packages.txt
	Repository string // such as main
	Name       string
	Version    string
	Origin     string // the source package, which vulnerabilities refer to
	SHA256     string // of the file
	License    string
	Commit     string // of Alpine's recipes, see FindCommits; not in the lock
}

// Shipping are the sets of packages that end up in images.
var Shipping = []string{"image", "boot", "kernel-virt", "kernel-lts", "container"}

// File is the name of the package file.
func (p Package) File() string { return p.Name + "-" + p.Version + ".apk" }

// Lock is what "make update" has found.
type Lock struct {
	Release  string // of Alpine, such as v3.25
	Packages []Package
}

const header = "# Written by \"make update\", do not edit.\n# set repository name version origin sha256 license\n"

// Write saves the lock.
func (l *Lock) Write(file string) error {
	var b bytes.Buffer
	b.WriteString(header + "#release " + l.Release + "\n")
	for _, p := range l.Packages {
		fmt.Fprintln(&b, p.Set, p.Repository, p.Name, p.Version, p.Origin, p.SHA256, p.License)
	}
	return engine.WriteFileAtomic(file, b.Bytes(), 0o644)
}

// Read reads a lock.
func Read(file string) (*Lock, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	l := &Lock{}
	for line := range strings.Lines(string(b)) {
		line = strings.TrimSpace(line)
		if r, ok := strings.CutPrefix(line, "#release "); ok {
			l.Release = r
		}
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.SplitN(line, " ", 7)
		if len(f) != 7 || len(f[5]) != 2*sha256.Size {
			return nil, fmt.Errorf("%s: cannot read %q", file, line)
		}
		l.Packages = append(l.Packages, Package{f[0], f[1], f[2], f[3], f[4], f[5], f[6], ""})
	}
	if l.Release == "" {
		return nil, fmt.Errorf("%s: no release", file)
	}
	return l, nil
}

// Select returns the packages of some sets, each once.
func (l *Lock) Select(sets ...string) (out []Package) {
	seen := map[string]bool{}
	for _, p := range l.Packages {
		if (len(sets) == 0 || slices.Contains(sets, p.Set)) && !seen[p.File()] {
			seen[p.File()] = true
			out = append(out, p)
		}
	}
	return out
}

// Sets reads which packages are wanted for what.
func Sets(file string) (names []string, sets map[string][]string, err error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, nil, err
	}
	sets = map[string][]string{}
	s := bufio.NewScanner(bytes.NewReader(b))
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		name, list, ok := strings.Cut(line, ":")
		if !ok || len(strings.Fields(list)) == 0 {
			return nil, nil, fmt.Errorf("%s: cannot read %q", file, line)
		}
		names, sets[name] = append(names, name), strings.Fields(list)
	}
	return names, sets, s.Err()
}

// Alpine is a release and where to get it.
type Alpine struct {
	Release  string // such as v3.25
	Mirror   string
	Security string // the database of vulnerabilities
	// Apk runs the package manager.
	Apk func(ctx context.Context, args ...string) ([]byte, error)
}

const arch = "x86_64"

// Apk runs the real package manager.
func Apk(ctx context.Context, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, "apk", args...).Output()
	if e := (*exec.ExitError)(nil); errors.As(err, &e) {
		err = fmt.Errorf("apk %s: %w\n%s", args[0], err, e.Stderr)
	}
	return out, err
}

func (a Alpine) url(p Package) string {
	return strings.Join([]string{a.Mirror, a.Release, p.Repository, arch, p.File()}, "/")
}

func (a Alpine) network(args ...string) []string {
	for _, r := range []string{"main", "community"} {
		args = append(args, "--repository", a.Mirror+"/"+a.Release+"/"+r)
	}
	return append(args, "--repositories-file", "/dev/null", "--no-cache")
}

// Resolve finds the newest versions of packages and all that they need. The
// checksums are missing.
func (a Alpine) Resolve(ctx context.Context, set string, names []string) ([]Package, error) {
	out, err := a.Apk(ctx, append(a.network("fetch", "--recursive", "--simulate", "--url"), names...)...)
	if err != nil {
		return nil, err
	}
	var urls []string
	for f := range strings.FieldsSeq(string(out)) {
		if strings.HasPrefix(f, a.Mirror) {
			urls = append(urls, f)
		}
	}
	if len(urls) == 0 {
		return nil, fmt.Errorf("found nothing for %s", set)
	}
	byURL, err := a.describe(ctx)
	if err != nil {
		return nil, err
	}
	var l []Package
	for _, u := range urls {
		p, ok := byURL[u]
		if !ok {
			return nil, fmt.Errorf("no description of %s", u)
		}
		p.Set = set
		l = append(l, p)
	}
	slices.SortFunc(l, func(x, y Package) int { return cmp.Compare(x.Name, y.Name) })
	return l, nil
}

func (a Alpine) describe(ctx context.Context) (map[string]Package, error) {
	out, err := a.Apk(ctx, append(a.network("query", "--available", "--format", "json", "--fields", "name,version,origin,license,download-url"), "*")...)
	if err != nil {
		return nil, err
	}
	var l []struct {
		Name, Version, Origin, License string
		URL                            string `json:"download-url"`
	}
	if err := json.Unmarshal(out, &l); err != nil {
		return nil, fmt.Errorf("apk query: %w", err)
	}
	byURL := map[string]Package{}
	for _, x := range l {
		rest := strings.TrimPrefix(x.URL, a.Mirror+"/"+a.Release+"/")
		repository, _, _ := strings.Cut(rest, "/")
		byURL[x.URL] = Package{Repository: repository, Name: x.Name, Version: x.Version, Origin: cmp.Or(x.Origin, x.Name), License: cmp.Or(x.License, "unknown")}
	}
	return byURL, nil
}

// Fetch downloads what is missing in a directory. A file whose checksum is
// known must have it; otherwise the checksum is set.
func (a Alpine) Fetch(ctx context.Context, dir string, l []Package) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for i := range l {
		p := &l[i]
		file := filepath.Join(dir, p.File())
		sum, err := checksum(file)
		if err == nil && (p.SHA256 == "" || p.SHA256 == sum) {
			p.SHA256 = sum
			continue
		}
		b, err := get(ctx, a.url(*p))
		if err != nil {
			return fmt.Errorf("%w\nThe mirror only has the latest version of a package. Put %s into %s, or run \"make update\"", err, p.File(), dir)
		}
		h := sha256.Sum256(b)
		sum = hex.EncodeToString(h[:])
		if p.SHA256 != "" && p.SHA256 != sum {
			return fmt.Errorf("%s is not the file that was locked: its SHA-256 is %s", a.url(*p), sum)
		}
		p.SHA256 = sum
		if err := engine.WriteFileAtomic(file, b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func checksum(file string) (string, error) {
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	_, err = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), err
}

// retryPause is the time before the first new attempt. Each one after it takes longer.
var retryPause = 2 * time.Second

// get downloads a file. It tries again if that may help: a release should not fail
// because a server was busy for a moment.
func get(ctx context.Context, url string) (b []byte, err error) {
	for i := range 5 {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil, err
			case <-time.After(retryPause << (i - 1)):
			}
		}
		var again bool
		if b, again, err = getOnce(ctx, url); err == nil || !again {
			return b, err
		}
	}
	return nil, err
}

func getOnce(ctx context.Context, url string) (b []byte, again bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, true, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, res.StatusCode >= 500 || res.StatusCode == http.StatusTooManyRequests, fmt.Errorf("%s: %s", url, res.Status)
	}
	b, err = io.ReadAll(res.Body)
	return b, true, err
}

// Finding is a package that should be updated.
type Finding struct {
	Package
	Newest string   // empty if it is the newest
	Fixes  []string // vulnerabilities that a newer version does not have
}

// Audit compares packages with the current state of the release.
func (a Alpine) Audit(ctx context.Context, l []Package) (out []Finding, err error) {
	byURL, err := a.describe(ctx)
	if err != nil {
		return nil, err
	}
	newest := map[string]string{}
	for _, p := range byURL {
		newest[p.Name] = p.Version
	}
	fixes := map[string]map[string][]string{} // by origin and version
	for _, r := range []string{"main", "community"} {
		b, err := get(ctx, a.Security+"/"+a.Release+"/"+r+".json")
		if err != nil {
			return nil, err
		}
		var db struct {
			Packages []struct {
				Pkg struct {
					Name     string
					Secfixes map[string][]string
				}
			}
		}
		if err := json.Unmarshal(b, &db); err != nil {
			return nil, fmt.Errorf("%s: %w", r, err)
		}
		for _, p := range db.Packages {
			fixes[p.Pkg.Name] = p.Pkg.Secfixes
		}
	}
	for _, p := range l {
		f := Finding{Package: p}
		if n := newest[p.Name]; n != "" {
			older, err := a.older(ctx, p.Version, n)
			if err != nil {
				return nil, err
			}
			if older {
				f.Newest = n
			}
		}
		for version, ids := range fixes[p.Origin] {
			if version == "0" {
				continue // never affected
			}
			older, err := a.older(ctx, p.Version, version)
			if err != nil {
				return nil, err
			}
			if older {
				f.Fixes = append(f.Fixes, ids...)
			}
		}
		if slices.Sort(f.Fixes); f.Newest != "" || len(f.Fixes) > 0 {
			f.Fixes = slices.Compact(f.Fixes)
			out = append(out, f)
		}
	}
	return out, nil
}

func (a Alpine) older(ctx context.Context, x, y string) (bool, error) {
	if x == y {
		return false, nil
	}
	out, err := a.Apk(ctx, "version", "-t", x, y)
	return strings.TrimSpace(string(out)) == "<", err
}
