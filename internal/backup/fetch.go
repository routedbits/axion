package backup

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/sha1" //nolint:gosec // that is how git names objects
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// This is the part of git that reads the top directory of a branch: other routers
// have theirs next to that of this one. Only the newest commit is fetched, without
// the files if the server is able to leave them out. Otherwise they pass by.
// What arrives is not trusted: sizes are limited, and objects are looked up by
// checksums that are calculated here.

const (
	objRefDelta = 7

	maxObjects = 1 << 20
	maxKept    = 8 << 20   // bytes of commits and directories in memory
	overhead   = 256       // of each one of them
	maxPassing = 512 << 20 // bytes of files that are not kept
)

var (
	errPack = errors.New("the git server sent data that cannot be read")
	errBig  = errors.New("the git repository is too large for a router; use one of its own for backups")
	// errMoved means that somebody else was faster.
	errMoved = errors.New("the branch changes all the time")
)

// dirEntry is a file or directory in a directory.
type dirEntry struct {
	mode, name string
	id         [sha1.Size]byte
}

const (
	modeDir  = "40000"
	modeFile = "100644"
)

// order is what git sorts by: directories as if a slash belonged to the name.
func (e dirEntry) order() string {
	if e.mode == modeDir {
		return e.name + "/"
	}
	return e.name
}

// writeWant asks for a commit without its history.
func writeWant(w io.Writer, id string, features []string) error {
	caps, filter := "agent=axion", ""
	if slices.Contains(features, "filter") {
		caps, filter = caps+" filter", packet("filter blob:none\n")
	}
	_, err := io.WriteString(w, packet("want "+id+" "+caps+"\n")+packet("deepen 1\n")+filter+"0000"+packet("done\n"))
	return err
}

// readTop reads the answer to writeWant, and returns the top directory, and all directories
// by their names.
func readTop(r io.Reader, id string) (top []dirEntry, trees map[string][]byte, err error) {
	in := bufio.NewReader(r)
	for range 10 {
		s, ok, err := readPacket(in)
		switch {
		case err != nil:
			return nil, nil, fmt.Errorf("no answer from the git server: %w", err)
		case !ok, strings.HasPrefix(s, "shallow "), strings.HasPrefix(s, "unshallow "):
			continue
		case strings.HasPrefix(s, "ERR ") && strings.Contains(s, "not our ref"):
			return nil, nil, errMoved
		case strings.HasPrefix(s, "ERR "):
			return nil, nil, fmt.Errorf("the git server says: %s", s[4:])
		case s != "NAK":
			return nil, nil, errPack
		}
		commits, trees, err := readPack(in)
		if err != nil {
			return nil, nil, err
		}
		line, _, _ := strings.Cut(string(commits[id]), "\n")
		tree, found := trees[strings.TrimPrefix(line, "tree ")]
		if !found {
			return nil, nil, errPack
		}
		top, err = parseTree(tree)
		return top, trees, err
	}
	return nil, nil, errPack
}

// readPack returns commits and directories by their names.
func readPack(in *bufio.Reader) (commits, trees map[string][]byte, err error) {
	var head [12]byte
	if _, err := io.ReadFull(in, head[:]); err != nil || string(head[:8]) != "PACK\x00\x00\x00\x02" {
		return nil, nil, errPack
	}
	n := binary.BigEndian.Uint32(head[8:])
	if n > maxObjects {
		return nil, nil, errBig
	}
	commits, trees = map[string][]byte{}, map[string][]byte{}
	kept, passing := int64(0), int64(0)
	var z io.ReadCloser
	for range n {
		kind, size, err := readObjectHead(in)
		if err != nil {
			return nil, nil, err
		}
		var base []byte
		keep := kind == objCommit || kind == objTree
		if kind == objRefDelta {
			var id [sha1.Size]byte
			if _, err := io.ReadFull(in, id[:]); err != nil {
				return nil, nil, errPack
			}
			// git sends what a difference refers to first. If it is not a
			// directory, neither is this.
			base, keep = trees[hex.EncodeToString(id[:])]
		}
		if keep {
			kept += size + overhead
		} else {
			passing += size
		}
		if kept > maxKept || passing > maxPassing {
			return nil, nil, errBig
		}
		// It reads no further than to the end of the object, as in has ReadByte.
		if z == nil {
			z, err = zlib.NewReader(in)
		} else {
			err = z.(zlib.Resetter).Reset(in, nil)
		}
		if err != nil {
			return nil, nil, errPack
		}
		var b []byte
		if keep {
			b = make([]byte, size)
			if _, err := io.ReadFull(z, b); err != nil {
				return nil, nil, errPack
			}
			size = 0 // is left
		}
		if got, err := io.Copy(io.Discard, io.LimitReader(z, size+1)); err != nil || got != size {
			return nil, nil, errPack
		}
		if !keep {
			continue
		}
		if kind == objRefDelta {
			if b, err = applyDelta(base, b); err != nil {
				return nil, nil, err
			}
			if kept += int64(len(b)); kept > maxKept {
				return nil, nil, errBig
			}
			kind = objTree
		}
		if kind == objCommit {
			commits[objectName(kind, b)] = b
		} else {
			trees[objectName(kind, b)] = b
		}
	}
	return commits, trees, nil
}

func readObjectHead(in io.ByteReader) (kind int, size int64, err error) {
	b, err := in.ReadByte()
	if err != nil {
		return 0, 0, errPack
	}
	kind, size = int(b>>4&7), int64(b&15)
	for shift := 4; b&0x80 != 0; shift += 7 {
		if b, err = in.ReadByte(); err != nil || shift > 32 {
			return 0, 0, errPack
		}
		size |= int64(b&0x7f) << shift
	}
	switch kind {
	case objCommit, objTree, objBlob, objTag, objRefDelta:
		return kind, size, nil
	}
	return 0, 0, errPack
}

// applyDelta builds an object from another one and the difference: a list of
// parts to copy and of new ones.
func applyDelta(base, delta []byte) ([]byte, error) {
	from, delta, ok1 := deltaSize(delta)
	to, delta, ok2 := deltaSize(delta)
	if !ok1 || !ok2 || from != uint64(len(base)) || to > maxKept {
		return nil, errPack
	}
	out := make([]byte, 0, to)
	for len(delta) > 0 {
		op := delta[0]
		delta = delta[1:]
		part := delta
		n := int(op)
		switch {
		case op == 0:
			return nil, errPack
		case op&0x80 != 0:
			var offset, size int
			for i := range 7 {
				if op>>i&1 == 0 {
					continue
				}
				if len(delta) == 0 {
					return nil, errPack
				}
				if i < 4 {
					offset |= int(delta[0]) << (8 * i)
				} else {
					size |= int(delta[0]) << (8 * (i - 4))
				}
				delta = delta[1:]
			}
			if size == 0 {
				size = 0x10000
			}
			if offset > len(base) {
				return nil, errPack
			}
			part, n = base[offset:], size
		default:
			delta = delta[min(n, len(delta)):]
		}
		if n > len(part) || uint64(len(out)+n) > to {
			return nil, errPack
		}
		out = append(out, part[:n]...)
	}
	if uint64(len(out)) != to {
		return nil, errPack
	}
	return out, nil
}

func deltaSize(b []byte) (n uint64, rest []byte, ok bool) {
	n, used := binary.Uvarint(b)
	if used <= 0 {
		return 0, nil, false
	}
	return n, b[used:], true
}

func parseTree(b []byte) (l []dirEntry, err error) {
	for len(b) > 0 {
		head, rest, found := bytes.Cut(b, []byte{0})
		mode, name, ok := strings.Cut(string(head), " ")
		if !found || !ok || mode == "" || strings.Trim(mode, "01234567") != "" || name == "" || strings.Contains(name, "/") || len(rest) < sha1.Size {
			return nil, errPack
		}
		l = append(l, dirEntry{mode: mode, name: name, id: [sha1.Size]byte(rest[:sha1.Size])})
		b = rest[sha1.Size:]
	}
	return l, nil
}

// withDir returns a directory with another subdirectory of that name.
func withDir(l []dirEntry, name string, id [sha1.Size]byte) []dirEntry {
	l = slices.DeleteFunc(slices.Clone(l), func(e dirEntry) bool { return e.name == name })
	e := dirEntry{mode: modeDir, name: name, id: id}
	i := 0
	for i < len(l) && l[i].order() < e.order() {
		i++
	}
	return slices.Insert(l, i, e)
}

func formatTree(l []dirEntry) []byte {
	var b bytes.Buffer
	for _, e := range l {
		b.WriteString(e.mode + " " + e.name + "\x00")
		b.Write(e.id[:])
	}
	return b.Bytes()
}
