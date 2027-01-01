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
	"time"

	"github.com/routedbits/axion/internal/engine"
)

// Errors that callers may want to tell apart.
var (
	ErrUnknown  = errors.New("no such zone is configured on this server")
	ErrNothing  = errors.New("there are no contents of this zone")
	ErrInUse    = errors.New("the zone is configured, so its contents are in use")
	errNoSpace  = fmt.Errorf("all zones together, with their history, need more than %d MB", maxStored>>20)
	errDamaged  = errors.New("the file is damaged")
	versionFile = "*.zone.gz"
)

// Version is one state of the contents of a zone.
type Version struct {
	Time time.Time `json:"time"` // when it was sent
	User string    `json:"user"`
	// SHA256 is of the contents exactly as they were sent, so it is the same on all
	// routers that got the same.
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

// Stored says for which zone there are contents.
type Stored struct {
	Server string `json:"server"`
	Zone   string `json:"zone"`
}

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

func (s store) all() (out []Stored) {
	l, _ := filepath.Glob(filepath.Join(s.dir, "*", "*")) // the pattern is valid
	for _, d := range l {
		z := Stored{filepath.Base(filepath.Dir(d)), zoneOf(filepath.Base(d))}
		if len(s.files(z)) > 0 {
			out = append(out, z)
		}
	}
	return out
}

// readVersion reads a file, without its contents if text is nil.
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
	r := bufio.NewReaderSize(z, 1<<10)
	head, err := r.ReadSlice('\n')
	if err != nil {
		return v, err
	}
	if err := json.Unmarshal(head, &v); err != nil || text == nil {
		return v, err
	}
	b, err := io.ReadAll(io.LimitReader(r, MaxZone+1))
	if err != nil {
		return v, err
	}
	if sum(b) != v.SHA256 {
		return v, errDamaged
	}
	*text = string(b)
	return v, nil
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// versions lists them, the newest first. Files that cannot be read are left out.
func (s store) versions(z Stored) (out []Version, files []string) {
	for _, f := range s.files(z) {
		if v, err := readVersion(f, nil); err == nil {
			out, files = append(out, v), append(files, f)
		}
	}
	return out, files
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

// add saves contents as the newest version and forgets the oldest ones.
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
	old := s.files(z)
	if s.size()+int64(b.Len()) > maxStored {
		return errNoSpace
	}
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
	var errs []error
	for i, f := range old {
		if i >= keep-1 {
			errs = append(errs, os.Remove(f))
		}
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
