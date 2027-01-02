package packages

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const licensesDir = "../../build/licenses"

// TestAllThatShipsHasALicense: whoever adds a package must add its license text, and
// look again when an update changes the license.
func TestAllThatShipsHasALicense(t *testing.T) {
	lock, err := Read("../../build/packages.lock")
	if err != nil {
		t.Fatal(err)
	}
	l, err := ReadLicenses(licensesDir)
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	modules, err := Modules(t.Context(), self)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "licenses.txt")
	ship := lock.Select(Shipping...)
	if err := l.Write(file, "1.0", ship, modules); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"axion 1.0: GPL-3.0-or-later; text: GPL-3.0\n", "axion programs for the kernel 1.0: GPL-2.0-or-later; text: GPL-2.0\n", "\nbird ", "\nGo go", "Broadcom Corporation",
		"Realtek Semiconductor Corporation", "GNU GENERAL PUBLIC LICENSE", "Copyright 2009 The Go Authors",
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %q", want)
		}
	}
	if n := strings.Count(string(b), "======== GPL-2.0 ========"); n != 1 {
		t.Errorf("the GPL is in it %d times", n)
	}

	for _, p := range ship {
		if l.License(p) == "custom" {
			t.Errorf("nobody knows the license of %s", p.Name)
		}
	}
	changed := Package{Name: "bird", Version: "4.0-r0", License: "GPL-3.0-or-later"}
	added := Package{Name: "unheard-of", Version: "1", License: "MIT"}
	for _, p := range []Package{changed, added} {
		if err := l.Write(file, "1.0", []Package{p}, nil); err == nil || !strings.Contains(err.Error(), p.Name) {
			t.Errorf("%s: err = %v", p.Name, err)
		}
	}
}

// TestNoticesAreOfWhatShips: after an update, the notices of the new source are needed.
func TestNoticesAreOfWhatShips(t *testing.T) {
	lock, err := Read("../../build/packages.lock")
	if err != nil {
		t.Fatal(err)
	}
	all, err := ReadNotices(licensesDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range all {
		b, err := os.ReadFile(n.File(licensesDir))
		if err != nil {
			t.Error(err)
			continue
		}
		for _, p := range lock.Select(Shipping...) {
			if p.Origin == n.Origin && !strings.HasPrefix(string(b), n.Title(p.Version)) {
				t.Errorf("the notices of %s are not from version %s, run \"make notices\"", n.Origin, p.Version)
			}
		}
	}
}

func TestCollectNotices(t *testing.T) {
	const conditions = " * Permission is granted,\n * without any warranty.\n"
	files := map[string]string{
		"x-1/COPYING":     "The license\n",
		"x-1/src/a.c":     "/*-\n * a.c: does things\n *\n * Copyright (c) 1999\n *\tThe Regents.  All rights reserved.\n *\n" + conditions + " */\nint a; /* not this */\n",
		"x-1/src/b.h":     "// Copyright 2001 Somebody\n//\n// Permission is granted,\n// without any warranty.\n#define B\n",
		"x-1/src/c.y":     "/* (C) 2002 Else */\n",
		"x-1/src/d.c":     "int d; /* without a limit */\n/*\n * Third Inc. gives this for unrestricted\n * use.\n * $Id: d.c 1.2 $\n */\n",
		"x-1/tests/e.c":   "/* Copyright 2003 Tester */\n",
		"x-1/src/text.md": "/* Copyright 2004 Writer */\n",
	}
	licenses, dir := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(licenses, "notices.txt"), []byte("# comment\nx COPYING ^src/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "x-1.tar.gz"), archive(t, files), 0o600); err != nil {
		t.Fatal(err)
	}
	all, err := ReadNotices(licenses)
	if err != nil || len(all) != 1 {
		t.Fatal(all, err)
	}
	b, err := all[0].Collect(t.Context(), dir, "1-r3")
	want := "From the source of x 1:\n\nThe license\n" +
		"\n--------\n\nCopyright (c) 1999 The Regents. All rights reserved.\nCopyright 2001 Somebody\n\n Permission is granted,\n without any warranty.\n" +
		"\n--------\n\n(C) 2002 Else\n" +
		"\n--------\n\n Third Inc. gives this for unrestricted\n use.\n"
	if err != nil || string(b) != want {
		t.Errorf("%v\n%s", err, b)
	}
}

// archive returns a compressed archive with files.
func archive(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	for name, text := range files {
		if err := w.WriteHeader(&tar.Header{Name: name, Size: int64(len(text)), Mode: 0o644, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestSources(t *testing.T) {
	commit, old := strings.Repeat("a", 40), strings.Repeat("b", 40)
	sum := func(s string) string { return fmt.Sprintf("%x", sha512.Sum512([]byte(s))) }
	recipe := "source=\"https://example.net/bird-$pkgver.tar.gz x.patch\"\n\nsha512sums=\"\n" +
		sum("the source") + "  bird-3.tar.gz\n" + sum("a patch") + "  x.patch\n\"\n"
	files := map[string][]byte{
		"/aports/" + commit + "/aports-" + commit + ".tar.gz?path=community/bird": archive(t, map[string]string{"aports/community/bird/APKBUILD": recipe, "aports/community/bird/x.patch": "a patch"}),
		"/aports/" + old + "/aports-" + old + ".tar.gz?path=main/musl":            archive(t, map[string]string{"aports/main/musl/APKBUILD": "pkgname=musl\n"}),
		"/files/bird-3.tar.gz": []byte("the source"),
	}
	retryPause = time.Millisecond
	busy := 2
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if busy > 0 {
			busy--
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		if f, ok := files[r.URL.RequestURI()]; ok {
			_, _ = w.Write(f)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	r := Recipes{Archive: srv.URL + "/aports", Distfiles: srv.URL + "/files"}

	// The commits are in the packages, and in the database of the base image.
	cache, dir, ctx := t.TempDir(), t.TempDir(), context.Background()
	locked := []Package{{Repository: "community", Name: "bird", Version: "3-r0", Origin: "bird"}, {Repository: "main", Name: "linux-firmware-x", Version: "1", Origin: "linux-firmware"}}
	for _, p := range locked {
		if err := os.WriteFile(filepath.Join(cache, p.File()), archive(t, map[string]string{".PKGINFO": "pkgname = x\ncommit = " + commit + "\n"}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := FindCommits(cache, locked); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(cache, "installed")
	if err := os.WriteFile(database, []byte("C:x\nP:musl-utils\nV:1-r7\nL:MIT\no:musl\nc:"+old+"\nF:usr\n\nP:bird-x\nV:3-r0\no:bird\nc:"+commit+"\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base, err := (&Lock{Packages: locked}).Installed(database)
	if err != nil || len(base) != 2 || base[0] != (Package{Repository: "main", Name: "musl-utils", Version: "1-r7", Origin: "musl", License: "MIT", Commit: old}) {
		t.Fatalf("%+v, %v", base, err)
	}

	all := slices.Concat(locked, base)
	if err := r.Fetch(ctx, dir, all); err != nil {
		t.Fatal(err)
	}
	for file, want := range map[string]string{"bird-3-r0/bird-3.tar.gz": "the source", "bird-3-r0/x.patch": "a patch", "bird-3-r0/APKBUILD": recipe, "musl-1-r7/APKBUILD": "pkgname=musl\n", "list": "bird-3-r0\nmusl-1-r7\n"} {
		if b, err := os.ReadFile(filepath.Join(dir, file)); err != nil || string(b) != want {
			t.Errorf("%s: %q, %v", file, b, err)
		}
	}
	// Somebody has replaced a file on the server.
	files["/files/bird-3.tar.gz"] = []byte("evil")
	if err := r.Fetch(ctx, t.TempDir(), all); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Errorf("err = %v", err)
	}
	musl := "/aports/" + old + "/aports-" + old + ".tar.gz?path=main/musl"
	files[musl] = archive(t, map[string]string{"../../APKBUILD": "pkgname=musl\n"})
	if err := r.Fetch(ctx, t.TempDir(), base); err == nil || !strings.Contains(err.Error(), "outside of it") {
		t.Errorf("err = %v", err)
	}
	// What is there needs no server.
	srv.Close()
	if err := r.Fetch(ctx, dir, all); err != nil {
		t.Error(err)
	}
}
