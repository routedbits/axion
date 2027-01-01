package dns

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/engine"
)

// Errors that callers may want to tell apart.
var (
	ErrUnknown     = errors.New("no such zone is configured on this server")
	ErrNothing     = errors.New("there are no contents of this zone")
	ErrInUse       = errors.New("the zone is configured, so its contents are in use")
	errNoSpace     = errors.New("there is no room for the contents, even without the history of all zones. Contents of zones that are not configured can be deleted")
	ErrOnlyEarlier = errors.New("the newest contents are damaged on the disk, so single records cannot be changed")
	errDamaged     = errors.New("the file is damaged")
	versionFile    = "*.zone.gz"
)

// Version is one state of the contents of a zone.
type Version struct {
	Time time.Time `json:"time"` // when it was sent
	User string    `json:"user"`
	// SHA256 is of the contents exactly as they were sent, so it is the same on all
	// routers that got the same.
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
	// Edited are names and types of records that were changed on this router since somebody
	// has sent the contents as a whole.
	Edited []string `json:"edited,omitempty"`
}

// Stored says for which zone there are contents.
type Stored struct {
	Server string `json:"server"`
	Zone   string `json:"zone"`
}

// maxHead is more than the first line of a file ever has.
const maxHead = 1 << 20

// store keeps the contents of zones on the disk. Each version has a file, so that a
// write can never damage an earlier one.
type store struct{ dir string }

func (s store) zoneDir(z Stored) string { return filepath.Join(s.dir, z.Server, fileName(z.Zone)) }

// files returns those of a zone, the newest first.
func (s store) files(z Stored) []string {
	l, _ := filepath.Glob(filepath.Join(s.zoneDir(z), versionFile)) // the pattern is valid
	slices.Sort(l)
	slices.Reverse(l)
	return l
}

// all returns the zones that have files. With an error, there may be more of them.
func (s store) all() (out []Stored, err error) {
	var errs []error
	read := func(elem ...string) []fs.DirEntry {
		l, err := os.ReadDir(filepath.Join(append([]string{s.dir}, elem...)...))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
		return l
	}
	for _, server := range read() {
		for _, zone := range read(server.Name()) {
			if slices.ContainsFunc(read(server.Name(), zone.Name()), func(f fs.DirEntry) bool {
				ok, _ := filepath.Match(versionFile, f.Name()) // the pattern is valid
				return ok
			}) {
				out = append(out, Stored{server.Name(), zoneOf(zone.Name())})
			}
		}
	}
	return out, errors.Join(errs...)
}

// readVersion reads a file and checks all of it. Without text, its contents are not kept.
func readVersion(file string, text *string) (v Version, err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("%s: %w", file, err)
		}
	}()
	f, err := os.Open(file)
	if err != nil {
		return v, err
	}
	defer func() { _ = f.Close() }()
	z, err := gzip.NewReader(f)
	if err != nil {
		return v, err
	}
	r := bufio.NewReaderSize(io.LimitReader(z, maxHead+MaxZone+1), 1<<10)
	head, err := r.ReadBytes('\n')
	if err != nil {
		return v, err
	}
	if err := json.Unmarshal(head, &v); err != nil {
		return v, err
	}
	h, b := sha256.New(), strings.Builder{}
	to := io.Writer(h)
	if text != nil {
		to = io.MultiWriter(h, &b)
	}
	if _, err := io.Copy(to, r); err != nil {
		return v, err
	}
	if hex.EncodeToString(h.Sum(nil)) != v.SHA256 {
		return v, errDamaged
	}
	if text != nil {
		*text = b.String()
	}
	return v, nil
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// versions lists them, the newest first. Damaged files are left out.
func (s store) versions(z Stored) (out []Version, files []string) {
	for _, f := range s.files(z) {
		if v, err := readVersion(f, nil); err == nil {
			out, files = append(out, v), append(files, f)
		}
	}
	return out, files
}

// newest tells whether a zone has files, and whether the newest of them can be read.
func (s store) newest(z Stored) (files, good bool) {
	all := s.files(z)
	if len(all) == 0 {
		return false, false
	}
	_, err := readVersion(all[0], nil)
	return true, err == nil
}

// read returns a version: 0 is the newest, 1 the one before.
func (s store) read(z Stored, n int) (v Version, text string, err error) {
	_, files := s.versions(z)
	if n < 0 || n >= len(files) {
		return v, "", ErrNothing
	}
	v, err = readVersion(files[n], &text)
	return v, text, err
}

func (s store) size() (total int64) {
	_ = filepath.WalkDir(s.dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if i, err := d.Info(); err == nil {
				total += i.Size()
			}
		}
		return nil
	})
	return total
}

// makeRoom forgets the oldest history of any zone until so many bytes fit. Contents in use
// stay.
func (s store) makeRoom(bytes int64) error {
	type file struct {
		name string
		info fs.FileInfo
	}
	var history []file
	zones, _ := s.all() // what cannot be read cannot be forgotten either
	for _, z := range zones {
		_, good := s.versions(z)
		for _, f := range s.files(z) {
			if i, err := os.Stat(f); err == nil && (len(good) == 0 || f != good[0]) {
				history = append(history, file{f, i})
			}
		}
	}
	slices.SortFunc(history, func(a, b file) int { return a.info.ModTime().Compare(b.info.ModTime()) })
	free := maxStored - s.size()
	need := bytes - free
	for _, f := range history {
		need -= f.info.Size()
	}
	if need > 0 {
		return errNoSpace // and nothing is lost for that
	}
	for _, f := range history {
		if free >= bytes {
			break
		}
		if err := os.Remove(f.name); err != nil {
			return err
		}
		free += f.info.Size()
	}
	return nil
}

// add saves contents as the newest version and forgets the oldest ones. But the last ones
// that were sent as a whole stay: changes of records never leave only changed contents.
func (s store) add(z Stored, v Version, text string) error {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	head, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(append(head, '\n'), text...))
	if err := errors.Join(err, w.Close()); err != nil {
		return err
	}
	if s.size()+int64(b.Len()) > maxStored {
		if err := s.makeRoom(int64(b.Len())); err != nil {
			return err
		}
	}
	old := s.files(z)
	next := 1
	if len(old) > 0 {
		if _, err := fmt.Sscanf(filepath.Base(old[0]), "%d", &next); err != nil {
			return fmt.Errorf("%s: %w", old[0], err)
		}
		next++
	}
	dir := s.zoneDir(z)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := engine.WriteFileAtomic(filepath.Join(dir, fmt.Sprintf("%010d.zone.gz", next)), b.Bytes(), 0o600); err != nil {
		return err
	}
	stay := min(len(old), keep-1)
	if len(v.Edited) > 0 && stay == keep-1 {
		for i, f := range old {
			if o, err := readVersion(f, nil); err == nil && len(o.Edited) == 0 {
				if i >= stay {
					old[stay-1], old[i] = old[i], old[stay-1]
				}
				break
			}
		}
	}
	var errs []error
	for _, f := range old[stay:] {
		errs = append(errs, os.Remove(f))
	}
	return errors.Join(errs...)
}

// remove forgets a zone with its history.
func (s store) remove(z Stored) error {
	if len(s.files(z)) == 0 {
		return ErrNothing
	}
	err := os.RemoveAll(s.zoneDir(z))
	_ = os.Remove(filepath.Join(s.dir, z.Server)) // if it was the last one
	_ = os.Remove(s.dir)
	return err
}
