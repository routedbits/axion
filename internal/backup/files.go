package backup

import (
	"crypto/sha1" //nolint:gosec // that is how git names objects
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
	maxNames   = 8 << 20 // bytes of directories and of the paths in them
	// zoneDir is where files are. Without IncludeZones, whatever is there stays.
	zoneDir = "dns/"
	// maxStale is how often to list the files again if one has changed since.
	maxStale = 3
)

// errStale means that a file is not what the list of files says.
var errStale = errors.New("it has other contents than a moment ago, or cannot be read")

// File is data of the router beside the configuration, such as the contents of a zone.
type File struct {
	Path string // in the directory of the router, with slashes: dns/...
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
func (s state) changes(l listing) (changed []File, gone []string) {
	if !l.known {
		return nil, nil
	}
	here := map[string]bool{}
	for _, f := range l.files {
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

// listing is the files of the router. They are unknown if nobody wants them in the backup, or
// if they cannot be listed, which is not the same as if there were none.
type listing struct {
	known bool
	files []File
}

func (m *Manager) list(wanted bool) (listing, error) {
	if !wanted || m.Files == nil {
		return listing{}, nil
	}
	l, err := m.Files()
	if err != nil {
		return listing{}, fmt.Errorf("zones: %w", err)
	}
	return listing{true, l}, nil
}

// addFiles adds one commit with the files that have changed, or with the first of them if
// they are many. It changes own, which is the directory as it is on the server.
func (p *pack) addFiles(d *Destination, to *state, own blobs, top []dirEntry, l listing) error {
	changed, gone := to.changes(l)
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
			return fmt.Errorf("%s: %w (%w)", f.Name, errStale, err)
		}
		// If the newest contents were damaged meanwhile, these are older ones.
		if sum(text) != f.SHA256 {
			return fmt.Errorf("%s: %w", f.Name, errStale)
		}
		own[f.Path], to.Files[f.Path] = rawName(p.add(objBlob, []byte(text))), f.SHA256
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

// find tells which configuration of this router a directory has. First comes the last one that
// arrived, as only other files may have changed. Then come those that wait, as the answer of
// the server may have got lost, and the oldest one of them, so that none is left out. Then all
// others, newest first: the router may have forgotten what it did, such as after the URL was
// changed.
func (m *Manager) find(d *Destination, own blobs, last uint64, waiting, history []engine.Commit) *engine.Commit {
	for path := range own {
		if path != file && !strings.HasPrefix(path, zoneDir) {
			return nil
		}
	}
	conf, found := own[file]
	var arrived []engine.Commit
	if i := slices.IndexFunc(history, func(c engine.Commit) bool { return c.Seq == last }); i >= 0 {
		arrived = history[i : i+1]
	}
	for _, l := range [][]engine.Commit{arrived, waiting, history} {
		for i := range l {
			if text, err := m.text(d, l[i].Seq); found && err == nil && blobOf(text) == conf {
				return &l[i]
			}
		}
	}
	return nil
}

// recognize returns the checksums of all files in a directory. Those that are not known
// already have to be versions that this router has or had, or ok is false.
func recognize(own blobs, known map[string]string, files []File) (out map[string]string, ok bool) {
	out = map[string]string{}
	for path := range own {
		if s, found := known[path]; found {
			out[path] = s
		}
	}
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
	left, room := maxEntries, maxNames
	var read func(id [sha1.Size]byte, prefix string, depth int) bool
	read = func(id [sha1.Size]byte, prefix string, depth int) bool {
		b, found := trees[hex.EncodeToString(id[:])]
		if !found || depth == maxDepth {
			return false
		}
		l, err := parseTree(b)
		left, room = left-len(l), room-len(b)-len(l)*len(prefix)
		if err != nil || left < 0 || room < 0 {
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
