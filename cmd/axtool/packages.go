package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/routedbits/axion/internal/packages"
)

const (
	setsFile    = "build/packages.txt"
	lockFile    = "build/packages.lock"
	cacheDir    = "cache/apk"
	birdPatches = "build/bird/*.patch"
	licensesDir = "build/licenses"
)

func alpine(release string) packages.Alpine {
	return packages.Alpine{Release: release, Mirror: "https://dl-cdn.alpinelinux.org/alpine", Security: "https://secdb.alpinelinux.org", Apk: packages.Apk}
}

// lock writes the newest versions of all packages to the lock file.
func lock(release string) error {
	names, sets, err := packages.Sets(setsFile)
	if err != nil {
		return err
	}
	a, l := alpine(release), &packages.Lock{Release: release}
	for _, set := range names {
		p, err := a.Resolve(context.Background(), set, sets[set])
		if err != nil {
			return err
		}
		if err := a.Fetch(context.Background(), cacheDir, p); err != nil {
			return err
		}
		l.Packages = append(l.Packages, p...)
	}
	return l.Write(lockFile)
}

func fetch(sets []string) error {
	l, err := packages.Read(lockFile)
	if err != nil {
		return err
	}
	return alpine(l.Release).Fetch(context.Background(), cacheDir, l.Select(sets...))
}

// audit fails if something that ships has a known vulnerability.
func audit() error {
	l, err := packages.Read(lockFile)
	if err != nil {
		return err
	}
	a := alpine(l.Release)
	found, err := a.Audit(context.Background(), l.Select(packages.Shipping...))
	if err != nil {
		return err
	}
	vulnerable := false
	for _, f := range found {
		fmt.Printf("%-24s %-22s", f.Name, f.Version)
		if f.Newest != "" {
			fmt.Printf(" newest: %s", f.Newest)
		}
		if len(f.Fixes) > 0 {
			vulnerable = true
			fmt.Printf("  VULNERABLE: %s", strings.Join(f.Fixes, " "))
		}
		fmt.Println()
	}
	if vulnerable {
		return errors.New("packages with known vulnerabilities, run \"make update\"")
	}
	fmt.Printf("%d packages could be newer, none has a vulnerability that Alpine knows and has fixed\n", len(found))
	return nil
}

func sbom(file, version, program string, sets []string) error {
	l, err := packages.Read(lockFile)
	if err != nil {
		return err
	}
	files, err := filepath.Glob(birdPatches)
	if err != nil {
		return err
	}
	patches := map[string][]string{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		patches["bird"] = append(patches["bird"], string(b))
	}
	texts, err := packages.ReadLicenses(licensesDir)
	if err != nil {
		return err
	}
	p := l.Select(sets...)
	for i := range p {
		p[i].License = texts.License(p[i])
	}
	return packages.WriteBOM(file, version, l.Release, program, p, patches)
}

// licenses writes the license texts of an image: of some sets of packages, of those in
// the database of a system, and of what is in the program.
func licenses(file, version, program, database string, sets []string) error {
	l, err := packages.Read(lockFile)
	if err != nil {
		return err
	}
	base, err := l.Installed(database)
	if err != nil {
		return err
	}
	modules, err := packages.Modules(context.Background(), program)
	if err != nil {
		return err
	}
	texts, err := packages.ReadLicenses(licensesDir)
	if err != nil {
		return err
	}
	return texts.Write(file, version, append(l.Select(sets...), base...), modules)
}

// sources downloads the source of all packages that ship, and of those in the
// database of a system. It also checks the notices that were collected from it.
func sources(dir, database string) error {
	l, err := packages.Read(lockFile)
	if err != nil {
		return err
	}
	locked := l.Select(packages.Shipping...)
	if err := alpine(l.Release).Fetch(context.Background(), cacheDir, locked); err != nil {
		return err
	}
	if err := packages.FindCommits(cacheDir, locked); err != nil {
		return err
	}
	base, err := l.Installed(database)
	if err != nil {
		return err
	}
	if err := recipes(l.Release).Fetch(context.Background(), dir, append(locked, base...)); err != nil {
		return err
	}
	return notices(dir, true)
}

// notices collects the copyright notices of packages from their source. If asked to
// check, it changes nothing and fails if they are not what is in the repository.
func notices(dir string, check bool) error {
	l, err := packages.Read(lockFile)
	if err != nil {
		return err
	}
	all, err := packages.ReadNotices(licensesDir)
	if err != nil {
		return err
	}
	var locked []packages.Package
	for _, p := range l.Select(packages.Shipping...) {
		if slices.ContainsFunc(all, func(n packages.Notices) bool { return n.Origin == p.Origin }) {
			locked = append(locked, p)
		}
	}
	ctx := context.Background()
	if !check { // otherwise "sources" has done it
		if err := alpine(l.Release).Fetch(ctx, cacheDir, locked); err != nil {
			return err
		}
		if err := packages.FindCommits(cacheDir, locked); err != nil {
			return err
		}
		if err := recipes(l.Release).Fetch(ctx, dir, locked); err != nil {
			return err
		}
	}
	for _, n := range all {
		i := slices.IndexFunc(locked, func(p packages.Package) bool { return p.Origin == n.Origin })
		if i < 0 {
			return fmt.Errorf("%s does not ship, remove it from %s/notices.txt", n.Origin, licensesDir)
		}
		version := locked[i].Version
		b, err := n.Collect(ctx, filepath.Join(dir, n.Origin+"-"+version), version)
		if err != nil {
			return err
		}
		file := n.File(licensesDir)
		if !check {
			if err := os.WriteFile(file, b, 0o644); err != nil {
				return err
			}
			continue
		}
		if have, err := os.ReadFile(file); err != nil || !bytes.Equal(have, b) {
			return fmt.Errorf("%s is not what the source says, run \"make notices\"", file)
		}
	}
	return nil
}

func recipes(release string) packages.Recipes {
	return packages.Recipes{
		Archive:   "https://gitlab.alpinelinux.org/alpine/aports/-/archive",
		Distfiles: "https://distfiles.alpinelinux.org/distfiles/" + release,
	}
}

func packageCommand(a []string) (known bool, err error) {
	switch {
	case len(a) == 2 && a[0] == "lock":
		return true, lock(a[1])
	case len(a) >= 1 && a[0] == "fetch":
		return true, fetch(a[1:])
	case len(a) == 1 && a[0] == "audit":
		return true, audit()
	case len(a) >= 5 && a[0] == "sbom":
		return true, sbom(a[1], a[2], a[3], a[4:])
	case len(a) >= 6 && a[0] == "licenses":
		return true, licenses(a[1], a[2], a[3], a[4], a[5:])
	case len(a) == 3 && a[0] == "sources":
		return true, sources(a[1], a[2])
	case len(a) == 2 && a[0] == "notices":
		return true, notices(a[1], false)
	}
	return false, nil
}
