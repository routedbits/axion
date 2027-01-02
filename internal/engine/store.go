package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Commit is one persisted configuration.
type Commit struct {
	Seq     uint64    `json:"seq"`
	Time    time.Time `json:"time"`
	User    string    `json:"user"`
	Comment string    `json:"comment,omitempty"`
	Config  string    `json:"config"`
}

// Store keeps the most recent commits, newest first.
type Store interface {
	// List leaves out the configurations, which may need much memory together.
	List() ([]Commit, error)
	Read(seq uint64) (Commit, error)
	// Newest returns the number of the last commit, also if it is damaged, or 0.
	Newest() uint64
	Append(c Commit) error
}

// DirStore keeps each commit in its own file, so that a write can never damage
// an earlier one.
type DirStore struct {
	Dir  string
	Keep int
}

const commitPattern = "commit-*.json"

func (s DirStore) files() []string {
	files, _ := filepath.Glob(filepath.Join(s.Dir, commitPattern)) // the pattern is valid
	sort.Sort(sort.Reverse(sort.StringSlice(files)))
	return files
}

// List implements Store. Unreadable files are reported but do not hide others.
func (s DirStore) List() ([]Commit, error) {
	var out []Commit
	var errs []error
	for _, f := range s.files() {
		c, err := read(f)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		c.Config = ""
		out = append(out, c)
	}
	return out, errors.Join(errs...)
}

// Read implements Store.
func (s DirStore) Read(seq uint64) (Commit, error) { return read(s.file(seq)) }

// Newest implements Store.
func (s DirStore) Newest() uint64 {
	for _, f := range s.files() {
		if seq, ok := number(f); ok {
			return seq
		}
	}
	return 0
}

// number returns that of the commit that a file is named after.
func number(file string) (seq uint64, ok bool) {
	_, err := fmt.Sscanf(filepath.Base(file), "commit-%d.json", &seq)
	return seq, err == nil
}

func (s DirStore) file(seq uint64) string {
	return filepath.Join(s.Dir, fmt.Sprintf("commit-%020d.json", seq))
}

func read(file string) (c Commit, err error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("%s: %w", file, err)
	}
	if seq, ok := number(file); !ok || seq != c.Seq {
		return c, fmt.Errorf("%s: has the number %d", file, c.Seq)
	}
	return c, nil
}

// Append implements Store.
func (s DirStore) Append(c Commit) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	if err := WriteFileAtomic(s.file(c.Seq), b, 0o600); err != nil {
		return err
	}
	files := s.files()
	for i := s.Keep; i < len(files); i++ {
		if err := os.Remove(files[i]); err != nil {
			return err
		}
	}
	return nil
}

// WriteFileAtomic replaces a file so that a crash leaves either the old or the
// new content.
func WriteFileAtomic(name string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(name)
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }() // fails after the rename, as intended
	_, err = f.Write(data)
	err = errors.Join(err, f.Chmod(mode), f.Sync(), f.Close())
	if err != nil {
		return err
	}
	if err := os.Rename(f.Name(), name); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
