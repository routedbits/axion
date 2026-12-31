package packages

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// mirror is a release with bird, which needs musl. The package manager is a
// stand-in that knows it; "make update" uses the real one.
type mirror struct {
	Alpine
	files map[string]string
	bird  string // the newest version
}

func newMirror(t *testing.T) *mirror {
	m := &mirror{bird: "3.4.1-r0"}
	m.files = map[string]string{
		"/alpine/v3.25/community/x86_64/bird-3.4.1-r0.apk": "bird", "/alpine/v3.25/main/x86_64/musl-1.2.6-r9.apk": "musl",
		"/db/v3.25/main.json":      `{"packages":[{"pkg":{"name":"musl","secfixes":{"1.2.6-r1":["CVE-1"],"0":["CVE-2"]}}}]}`,
		"/db/v3.25/community.json": `{"packages":[{"pkg":{"name":"bird","secfixes":{"3.4.2-r0":["CVE-4","CVE-3"],"3.4.2-r1":["CVE-3"],"3.0.0-r0":["CVE-0"]}}}]}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f, ok := m.files[r.URL.Path]; ok {
			_, _ = w.Write([]byte(f))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	m.Alpine = Alpine{Release: "v3.25", Mirror: srv.URL + "/alpine", Security: srv.URL + "/db", Apk: m.apk}
	return m
}

func (m *mirror) apk(_ context.Context, args ...string) ([]byte, error) {
	birdURL, muslURL := m.Mirror+"/v3.25/community/x86_64/bird-"+m.bird+".apk", m.Mirror+"/v3.25/main/x86_64/musl-1.2.6-r9.apk"
	switch args[0] {
	case "fetch":
		return []byte(birdURL + "\n" + muslURL + "\n"), nil
	case "query":
		return fmt.Appendf(nil, `[{"name":"bird","version":%q,"origin":"bird","license":"GPL-2.0-or-later","download-url":%q},
			{"name":"musl","version":"1.2.6-r9","license":"MIT","download-url":%q}]`, m.bird, birdURL, muslURL), nil
	case "version": // good enough for these versions
		return []byte(map[int]string{-1: "<", 0: "=", 1: ">"}[strings.Compare(args[2], args[3])] + "\n"), nil
	}
	return nil, fmt.Errorf("unexpected %v", args)
}

func TestLockFetchAudit(t *testing.T) {
	m, ctx, dir := newMirror(t), context.Background(), t.TempDir()
	cache := filepath.Join(dir, "cache")
	p, err := m.Resolve(ctx, "image", []string{"bird"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Fetch(ctx, cache, p); err != nil {
		t.Fatal(err)
	}
	l := &Lock{Release: "v3.25", Packages: p}
	file := filepath.Join(dir, "lock")
	if err := l.Write(file); err != nil {
		t.Fatal(err)
	}
	got, err := Read(file)
	if err != nil || got.Release != "v3.25" || !slices.Equal(got.Packages, p) || len(p) != 2 || p[0].File() != "bird-3.4.1-r0.apk" || p[1].Origin != "musl" {
		t.Fatalf("read %+v, %v, want %+v", got, err, p)
	}
	if len(got.Select("other")) != 0 || len(got.Select("image", "image")) != 2 {
		t.Error("wrong selection")
	}

	// The mirror moves on: what is in the cache is enough to build again.
	m.bird = "3.4.2-r1"
	delete(m.files, "/alpine/v3.25/community/x86_64/bird-3.4.1-r0.apk")
	if err := m.Fetch(ctx, cache, got.Packages); err != nil {
		t.Errorf("not from the cache: %v", err)
	}
	if err := m.Fetch(ctx, filepath.Join(dir, "empty"), got.Packages); err == nil || !strings.Contains(err.Error(), "make update") {
		t.Errorf("err = %v", err)
	}
	// Somebody has replaced a file, on the mirror and in the cache.
	m.files["/alpine/v3.25/main/x86_64/musl-1.2.6-r9.apk"] = "evil"
	if err := os.WriteFile(filepath.Join(cache, "musl-1.2.6-r9.apk"), []byte("evil"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := m.Fetch(ctx, cache, got.Packages); err == nil || !strings.Contains(err.Error(), "not the file that was locked") {
		t.Errorf("err = %v", err)
	}

	found, err := m.Audit(ctx, got.Packages)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].Name != "bird" || found[0].Newest != "3.4.2-r1" || !slices.Equal(found[0].Fixes, []string{"CVE-3", "CVE-4"}) {
		t.Errorf("found %+v", found)
	}
}

func TestDamagedFiles(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f")
	for _, text := range []string{"image main musl\n", "# nothing\n"} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(file); err == nil {
			t.Errorf("%q accepted", text)
		}
	}
	if err := os.WriteFile(file, []byte("image:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Sets(file); err == nil {
		t.Error("an empty set accepted")
	}
}

// TestLockIsComplete: whoever adds a package must lock it.
func TestLockIsComplete(t *testing.T) {
	names, sets, err := Sets("../../build/packages.txt")
	if err != nil {
		t.Fatal(err)
	}
	l, err := Read("../../build/packages.lock")
	if err != nil {
		t.Fatal(err)
	}
	for _, set := range names {
		for _, want := range sets[set] {
			if !slices.ContainsFunc(l.Select(set), func(p Package) bool { return p.Name == want }) {
				t.Errorf("%s: %s is not locked, run \"make update\"", set, want)
			}
		}
	}
}

func TestBillOfMaterials(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "sbom.json")
	if err := WriteBOM(file, "1.0", "v3.25", self, []Package{{Name: "bird", Version: "3.4.1-r0", Origin: "bird", License: "GPL-2.0-or-later"}, {Name: "zlib", Version: "1"}}, map[string][]string{"bird": {"--- a/x"}}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "pkg:apk/alpine/bird@3.4.1-r0?arch=x86_64") {
		t.Errorf("%s", raw)
	}
	l, err := ReadBOM(file)
	if err != nil || l[0] != (Component{"bird", "3.4.1-r0", "alpine", "GPL-2.0-or-later", true}) || l[1].Patched || !slices.ContainsFunc(l, func(c Component) bool { return c.Name == "stdlib" && c.Kind == "go" }) {
		t.Errorf("%+v, %v", l, err)
	}
}
