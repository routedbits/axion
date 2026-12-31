package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/routedbits/axion/internal/packages"
)

const (
	setsFile    = "build/packages.txt"
	lockFile    = "build/packages.lock"
	cacheDir    = "cache/apk"
	birdPatches = "build/bird/*.patch"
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
	found, err := a.Audit(context.Background(), l.Select("image", "boot", "kernel-virt", "kernel-lts", "container"))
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
	return packages.WriteBOM(file, version, l.Release, program, l.Select(sets...), patches)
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
	}
	return false, nil
}
