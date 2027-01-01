package backup

import (
	"crypto/sha1" //nolint:gosec // that is how git names objects
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/engine"
)

const (
	// maxBatch is how many bytes of files go into one push, more or less. The others
	// follow, so that they are never in memory together.
	maxBatch = 1 << 20
	// Directories are read from the server, so there are limits for them.
	maxDepth   = 4
	maxEntries = 1 << 17
)

// File is data of the router beside the configuration, such as the contents of a zone.
type File struct {
	Path string // in the directory of the router, with slashes
	Name string // for people
	// SHA256 is of the text, or empty if that cannot be read. Then the backup keeps what
	// it has.
	SHA256 string
	User   string
	Time   time.Time
	Note   string // what else is good to know about the change
	// Read returns the text: 0 is the present one, 1 the one before.
	Read func(version int) (string, error)
}

// blobs are files by their path, with the names that git has for their contents.
type blobs map[string][sha1.Size]byte

func blobOf(text string) [sha1.Size]byte { return rawName(objectName(objBlob, []byte(text))) }

func sum(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:])
}

// changes returns which files are not in the backup as they are now, and the paths of
// those that should not be there any more.
func (s state) changes(files []File) (changed []File, gone []string) {
	here := map[string]bool{}
	for _, f := range files {
		here[f.Path] = true
		if f.SHA256 != "" && s.Files[f.Path] != f.SHA256 {
			changed = append(changed, f)
		}
	}
	for p := range s.Files {
		if !here[p] {
			gone = append(gone, p)
		}
	}
	slices.Sort(gone)
	return changed, gone
}

func (m *Manager) files() ([]File, error) {
	if m.Files == nil {
		return nil, nil
	}
	return m.Files()
}

// addFiles adds one commit with the files that have changed, or with the first of them if
// they are many. It changes own, which is the directory as it is on the server.
func (p *pack) addFiles(d *Destination, to *state, own blobs, top []dirEntry, files []File) error {
	changed, gone := to.changes(files)
	to.Files = maps.Clone(to.Files)
	if to.Files == nil {
		to.Files = map[string]string{}
	}
	r := revision{dir: d.Directory, host: d.Hostname}
	var names, lines []string
	users := map[string]bool{}
	for _, f := range changed {
		if p.objects.Len() >= maxBatch {
			break
		}
		text, err := f.Read(0)
		if err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
		// This is what was read, even if there is something newer by now.
		own[f.Path], to.Files[f.Path] = rawName(p.add(objBlob, []byte(text))), sum(text)
		if r.author = clean(f.User); f.Time.After(r.time) {
			r.time = f.Time
		}
		users[r.author] = true
		names, lines = append(names, f.Name), append(lines, f.Name+": "+f.Note)
	}
	for _, path := range gone {
		delete(own, path)
		delete(to.Files, path)
		names, lines = append(names, path), append(lines, path+": removed")
	}
	if len(users) != 1 || len(gone) > 0 || r.author == "" {
		r.author = "axion"
	}
	if r.time.IsZero() {
		r.time = time.Now()
	}
	tree := p.tree(own)
	if tree == to.Tree {
		return nil
	}
	what := names[0]
	if len(names) > 1 {
		what = fmt.Sprintf("%d files", len(names))
	}
	r.tree, r.message = tree, d.Directory+": "+what+"\n\n"+strings.Join(lines, "\n")
	to.Tree, to.Head = tree, p.commit(r, top, to.Head)
	return nil
}

// find tells which configuration of this router a directory has, and which of its files.
// First come configurations that wait, as the answer of the server may have got lost, and
// the oldest one of them, so that none is left out. Then all others, newest first: the
// router may have forgotten what it did, such as after the URL was changed.
func (m *Manager) find(d *Destination, own blobs, waiting, history []engine.Commit, files []File) (*engine.Commit, map[string]string) {
	conf, found := own[file]
	if !found {
		return nil, nil
	}
	for _, l := range [][]engine.Commit{waiting, history} {
		for i := range l {
			if text, err := m.text(d, l[i].Seq); err == nil && blobOf(text) == conf {
				if known, ok := recognize(own, files); ok {
					return &l[i], known
				}
				return nil, nil
			}
		}
	}
	return nil, nil
}

// recognize returns the checksums of the files in a directory if this router has or had
// all of them.
func recognize(own blobs, files []File) (map[string]string, bool) {
	out := map[string]string{}
	for _, f := range files {
		id, there := own[f.Path]
		for n := 0; there && out[f.Path] == ""; n++ {
			text, err := f.Read(n)
			if err != nil {
				return nil, false
			}
			if blobOf(text) == id {
				out[f.Path] = sum(text)
			}
		}
	}
	return out, len(out) == len(own)-1 // the other one is the configuration
}

// tree adds a directory with everything in it. The same content always has the same name,
// which tells whether it is on the server.
func (p *pack) tree(files blobs) string {
	var l []dirEntry
	below := map[string]blobs{}
	for path, id := range files {
		dir, rest, deeper := strings.Cut(path, "/")
		if !deeper {
			l = append(l, dirEntry{mode: modeFile, name: path, id: id})
			continue
		}
		if below[dir] == nil {
			below[dir] = blobs{}
		}
		below[dir][rest] = id
	}
	for dir, b := range below {
		l = append(l, dirEntry{mode: modeDir, name: dir, id: rawName(p.tree(b))})
	}
	slices.SortFunc(l, func(a, b dirEntry) int { return strings.Compare(a.order(), b.order()) })
	return p.add(objTree, formatTree(l))
}

// readTree lists all files below a directory. ok is false if there is something that no
// router makes.
func readTree(trees map[string][]byte, id [sha1.Size]byte) (out blobs, ok bool) {
	out = blobs{}
	left := maxEntries
	var read func(id [sha1.Size]byte, prefix string, depth int) bool
	read = func(id [sha1.Size]byte, prefix string, depth int) bool {
		b, found := trees[hex.EncodeToString(id[:])]
		if !found || depth == maxDepth {
			return false
		}
		l, err := parseTree(b)
		if left -= len(l); err != nil || left < 0 {
			return false
		}
		for _, e := range l {
			switch e.mode {
			case modeFile:
				out[prefix+e.name] = e.id
			case modeDir:
				if !read(e.id, prefix+e.name+"/", depth+1) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	return out, read(id, "", 0)
}
