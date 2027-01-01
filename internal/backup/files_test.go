package backup

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/engine"
)

// TestLongNames: a few kilobytes from the server must not become gigabytes here.
func TestLongNames(t *testing.T) {
	blob := blobOf("x")
	trees := map[string][]byte{}
	add := func(l ...dirEntry) (id [20]byte) {
		b := formatTree(l)
		name := objectName(objTree, b)
		trees[name] = b
		return rawName(name)
	}
	var many []dirEntry
	for i := range 5000 {
		many = append(many, dirEntry{mode: modeFile, name: fmt.Sprint(i), id: blob})
	}
	id := add(many...)
	if l, ok := readTree(trees, id); !ok || len(l) != 5000 {
		t.Errorf("%d usual files, %v", len(l), ok)
	}
	// One long name above many files, and many names of the same large directory.
	if l, ok := readTree(trees, add(dirEntry{mode: modeDir, name: strings.Repeat("a", 400_000), id: id})); ok || len(l) > 100 {
		t.Errorf("long name: %d files, %v", len(l), ok)
	}
	long := add(dirEntry{mode: modeFile, name: strings.Repeat("a", 1<<20), id: blob})
	var same []dirEntry
	for i := range 1000 {
		same = append(same, dirEntry{mode: modeDir, name: fmt.Sprint(i), id: long})
	}
	if l, ok := readTree(trees, add(same...)); ok || len(l) > 20 {
		t.Errorf("the same directory: %d files, %v", len(l), ok)
	}
	if _, ok := readTree(trees, rawName(hex.EncodeToString(blob[:]))); ok {
		t.Error("a missing directory is not noticed")
	}
}

// counting counts requests to the server.
type counting struct {
	http.RoundTripper
	n atomic.Int64
}

func (c *counting) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return c.RoundTripper.RoundTrip(r)
}

// fileRig is a router with files that a test can change.
type fileRig struct {
	*rig
	dir string
	web *counting
	d   Destination

	files sync.Mutex
	list  []File
	err   error
	reads int // of the list
}

func newFileRig(t *testing.T) *fileRig {
	dir := repo(t)
	srv := overHTTPS(t, dir, "")
	r := &fileRig{rig: newRig(t), dir: dir, web: &counting{RoundTripper: srv.Client().Transport}}
	r.transport = r.web
	r.Files = func() ([]File, error) {
		r.files.Lock()
		defer r.files.Unlock()
		r.reads++
		return r.list, r.err
	}
	r.d = Destination{Name: "x", URL: srv.URL + "/routers.git", Branch: "main", Directory: "edge1", Hostname: "edge1", IncludeZones: true}
	return r
}

// has sets the only file, with its versions, the newest first.
func (r *fileRig) has(err error, versions ...string) {
	r.files.Lock()
	r.err, r.list = err, nil
	if len(versions) > 0 {
		r.list = []File{{Path: "dns/ns1/example.net", Name: "example.net on ns1", SHA256: sum(versions[0]), User: "a", Time: time.Unix(1767000100, 0), Note: "sent by a", Read: func(n int) (string, error) {
			if n >= len(versions) {
				return "", os.ErrNotExist
			}
			return versions[n], nil
		}}}
	}
	r.files.Unlock()
	r.Saved()
}

// forget is an answer that got lost: the router does not know what the server has.
func (r *fileRig) forget() {
	r.Manager.mu.Lock()
	defer r.Manager.mu.Unlock()
	e := r.entries["x"]
	e.state = state{URL: e.URL, Branch: e.Branch, Directory: e.Directory}
}

func (r *fileRig) shows(t *testing.T, conf, zone string) {
	t.Helper()
	got := git(t, r.dir, "show", "main:edge1/axion.conf")
	if got != conf {
		t.Errorf("configuration %q instead of %q", got, conf)
	}
	if got := git(t, r.dir, "show", "main:edge1/dns/ns1/example.net"); got != zone {
		t.Errorf("zone %q instead of %q", got, zone)
	}
}

func all(s Status) bool { return done(s) && s.WaitingFiles == 0 }

// TestOlderText: the newest contents were damaged after they were listed, so that the ones
// before are read.
func TestOlderText(t *testing.T) {
	r := newFileRig(t)
	r.save("jo", "one", "one")
	r.has(nil, "good")
	r.Configure([]Destination{r.d})
	r.start(t)
	r.wait(t, "first", all)
	r.files.Lock()
	r.list[0].SHA256 = sum("newest")
	r.files.Unlock()
	r.Saved()
	if s := r.wait(t, "damaged", failed("example.net on ns1")); s.WaitingFiles != 1 || time.Until(s.NextAttempt) < 30*time.Second {
		t.Errorf("%+v", s)
	}
	n := r.web.n.Load()
	r.shows(t, "one", "good")
	time.Sleep(500 * time.Millisecond)
	if more := r.web.n.Load() - n; more > 0 {
		t.Errorf("%d requests without a reason", more)
	}
	// Configurations do not wait for that.
	r.save("jo", "two", "two")
	r.wait(t, "a configuration", func(s Status) bool { return s.Waiting == 0 })
	r.shows(t, "two", "good")
	r.has(nil, "good")
	r.wait(t, "repaired", all)
}

// TestUnknownFiles: if the files cannot be listed, configurations arrive nevertheless, and
// nobody thinks that the files are gone.
func TestUnknownFiles(t *testing.T) {
	r := newFileRig(t)
	r.save("jo", "one", "one")
	r.has(nil, "zone")
	r.Configure([]Destination{r.d})
	r.start(t)
	r.wait(t, "first", all)
	r.has(errors.New("input/output error"))
	r.save("jo", "two", "two")
	r.wait(t, "a configuration", func(s Status) bool { return s.Waiting == 0 && strings.Contains(s.Error, "input/output error") })
	r.shows(t, "two", "zone")
	r.forget()
	r.save("jo", "three", "three")
	r.wait(t, "after a lost answer", func(s Status) bool { return s.Waiting == 0 && strings.Contains(s.Error, "input/output error") })
	r.shows(t, "three", "zone")
	r.has(nil, "zone")
	r.wait(t, "the disk works again", all)
	r.has(nil)
	r.wait(t, "deleted", all)
	if got := files(t, r.dir); got != "edge1/axion.conf" {
		t.Error(got)
	}
}

// TestZonesIfWanted: nothing leaves the router because somebody forgot a statement, and
// without it, what is in the repository stays as it is.
func TestZonesIfWanted(t *testing.T) {
	r := newFileRig(t)
	on, off := r.d, r.d
	off.IncludeZones = false
	r.save("jo", "one", "one")
	r.has(nil, "first")
	r.Configure([]Destination{off})
	r.start(t)
	r.wait(t, "without zones", all)
	r.save("jo", "two", "two")
	r.wait(t, "without zones", all)
	if got := files(t, r.dir); got != "edge1/axion.conf" || r.reads != 0 {
		t.Errorf("%s, and the zones were listed %d times", got, r.reads)
	}
	r.Configure([]Destination{on})
	r.wait(t, "with zones", all)
	r.shows(t, "two", "first")

	// Removed again.
	r.Configure([]Destination{off})
	r.files.Lock()
	reads := r.reads
	r.files.Unlock()
	r.has(nil, "second", "first")
	r.save("jo", "three", "three")
	r.wait(t, "without zones again", all)
	r.shows(t, "three", "first")
	r.forget()
	r.save("jo", "four", "four")
	r.wait(t, "a lost answer", all)
	r.shows(t, "four", "first")
	r.files.Lock()
	if r.reads != reads {
		t.Error("the zones were listed without the statement")
	}
	r.files.Unlock()

	// It goes on with what it knows, and does not replace what it does not.
	r.Configure([]Destination{on})
	r.wait(t, "with zones again", all)
	r.shows(t, "four", "second")
	r.Configure([]Destination{off})
	change(t, clone(t, r.dir), "edge1/dns/ns1/example.net", "by hand")
	r.save("jo", "five", "five")
	r.wait(t, "zones are not its business", all)
	r.shows(t, "five", "by hand")

	// Two at once, and the second one is like the one that is there.
	change(t, clone(t, r.dir), "edge1/dns/ns1/example.net", "by hand again")
	r.mu.Lock()
	n := uint64(len(r.commits))
	r.commits = append([]engine.Commit{{Seq: n + 2, Time: time.Unix(1767000100, 0), User: "jo", Comment: "back", Config: "five"},
		{Seq: n + 1, Time: time.Unix(1767000100, 0), User: "jo", Comment: "a mistake", Config: "bad"}}, r.commits...)
	r.mu.Unlock()
	r.Saved()
	r.wait(t, "a rollback", func(s Status) bool { return all(s) && s.Waiting == 0 })
	if log := git(t, r.dir, "log", "-2", "--format=%s", "main"); log != "edge1: back\nedge1: a mistake\n" {
		t.Errorf("log: %s", log)
	}
	r.shows(t, "five", "by hand again")
	r.Configure([]Destination{on})
	r.wait(t, "by hand", failed(ErrForeign.Error()))
	r.shows(t, "five", "by hand again")
	if err := r.Push("x", true); err != nil {
		t.Fatal(err)
	}
	r.wait(t, "adopted", all)
	r.shows(t, "five", "second")

	// Other files were never its own.
	r.Configure([]Destination{off})
	change(t, clone(t, r.dir), "edge1/notes", "by hand")
	r.save("jo", "six", "six")
	r.wait(t, "another file", failed(ErrForeign.Error()))
	git(t, r.dir, "fsck", "--strict")
}
