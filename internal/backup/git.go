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
	"strconv"
	"strings"
	"time"
)

// This is the part of git that is needed to add commits to a branch: objects,
// packs and the push protocol (gitprotocol-pack). See fetch.go for what is read.

const (
	objCommit = 1
	objTree   = 2
	objBlob   = 3
	objTag    = 4
)

var objNames = map[int]string{objCommit: "commit", objTree: "tree", objBlob: "blob"}

const noObject = "0000000000000000000000000000000000000000"

// pack collects objects for the server.
type pack struct {
	objects bytes.Buffer
	seen    map[string]bool
}

func objectName(kind int, content []byte) string {
	h := sha1.New()                                                             //nolint:gosec // see above
	_, _ = h.Write(fmt.Appendf(nil, "%s %d\x00", objNames[kind], len(content))) // never fails
	_, _ = h.Write(content)
	return hex.EncodeToString(h.Sum(nil))
}

// add returns the name of an object after adding it.
func (p *pack) add(kind int, content []byte) string {
	id := objectName(kind, content)
	if p.seen[id] {
		return id
	}
	if p.seen == nil {
		p.seen = map[string]bool{}
	}
	p.seen[id] = true
	// Four bits of the size are in the first byte, seven in each that follows.
	n := len(content)
	b := byte(kind<<4 | n&15)
	for n >>= 4; n > 0; n >>= 7 {
		p.objects.WriteByte(b | 0x80)
		b = byte(n & 0x7f)
	}
	p.objects.WriteByte(b)
	z := zlib.NewWriter(&p.objects)
	_, _ = z.Write(content) // a buffer takes everything
	_ = z.Close()
	return id
}

func (p *pack) bytes() []byte {
	out := append([]byte("PACK"), 0, 0, 0, 2)
	out = binary.BigEndian.AppendUint32(out, uint32(len(p.seen)))
	out = append(out, p.objects.Bytes()...)
	sum := sha1.Sum(out) //nolint:gosec // see above
	return append(out, sum[:]...)
}

// revision is one configuration to store.
type revision struct {
	dir, content string
	author, host string
	time         time.Time
	message      string
}

// clean removes what would end a name in a commit.
func clean(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < ' ' || r == '<' || r == '>' || r == 0x7f {
			return -1
		}
		return r
	}, s))
}

func rawName(id string) (raw [sha1.Size]byte) {
	_, _ = hex.Decode(raw[:], []byte(id)) // is hexadecimal
	return raw
}

// directory adds the directory of a router. The same content always has the same
// name, which tells whether it is on the server.
func (p *pack) directory(content string) string {
	return p.add(objTree, formatTree([]dirEntry{{mode: "100644", name: file, id: rawName(p.add(objBlob, []byte(content)))}}))
}

// commit adds a commit that changes one directory, next to others.
func (p *pack) commit(r revision, others []dirEntry, parent string) string {
	tree := p.add(objTree, formatTree(withDir(others, r.dir, rawName(p.directory(r.content)))))
	var b strings.Builder
	fmt.Fprintf(&b, "tree %s\n", tree)
	if parent != "" {
		fmt.Fprintf(&b, "parent %s\n", parent)
	}
	who := fmt.Sprintf("%s <%s@%s> %d +0000", clean(r.author), strings.ReplaceAll(clean(r.author), " ", "-"), clean(r.host), r.time.Unix())
	fmt.Fprintf(&b, "author %s\ncommitter %s\n\n%s\n", who, who, strings.TrimSpace(strings.ReplaceAll(r.message, "\x00", "")))
	return p.add(objCommit, []byte(b.String()))
}

// Packets have their length in front, in hexadecimal. An empty one, with the
// length 0, ends a list.

const maxPacket = 65520

func packet(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

// readPacket returns ok = false for the end of a list.
func readPacket(r io.Reader) (s string, ok bool, err error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return "", false, err
	}
	n, err := strconv.ParseUint(string(head[:]), 16, 16)
	switch {
	case err != nil:
		return "", false, errors.New("the server does not speak the git protocol")
	case n == 0:
		return "", false, nil
	case n < 4 || n > maxPacket:
		return "", false, errors.New("bad packet from the git server")
	}
	b := make([]byte, n-4)
	_, err = io.ReadFull(r, b)
	return strings.TrimSuffix(string(b), "\n"), true, err
}

// readHead reads what the server has and returns the commit of a branch, or ""
// if there is no such branch, and the features of the server.
func readHead(r io.Reader, branch string) (head string, features []string, err error) {
	for first := true; ; {
		s, ok, err := readPacket(r)
		if err != nil {
			return "", nil, err
		}
		if !ok {
			return head, features, nil
		}
		if msg, bad := strings.CutPrefix(s, "ERR "); bad {
			return "", nil, fmt.Errorf("the git server says: %s", msg)
		}
		if strings.HasPrefix(s, "version ") {
			continue
		}
		s, list, _ := strings.Cut(s, "\x00")
		if first {
			first, features = false, strings.Fields(list)
			if slices.Contains(features, "object-format=sha256") {
				return "", nil, errors.New("the git server has a SHA-256 repository, only SHA-1 is supported")
			}
		}
		if id, name, _ := strings.Cut(s, " "); name == "refs/heads/"+branch && len(id) == len(noObject) {
			head = id
		}
	}
}

// writeUpdate asks to move a branch, which the server only does if it is still
// where it was.
func writeUpdate(w io.Writer, branch, from, to string, objects []byte) error {
	if from == "" {
		from = noObject
	}
	b := bufio.NewWriter(w)
	_, _ = b.WriteString(packet(fmt.Sprintf("%s %s refs/heads/%s\x00report-status agent=axion", from, to, branch)) + "0000")
	_, _ = b.Write(objects)
	return b.Flush() // returns earlier errors, too
}

// readReport reads whether the server has accepted an update.
func readReport(r io.Reader) error {
	accepted := false
	for {
		s, ok, err := readPacket(r)
		switch {
		case err != nil:
			return fmt.Errorf("no answer from the git server: %w", err)
		case !ok && accepted:
			return nil
		case !ok:
			return errors.New("the git server did not confirm the update")
		}
		if status, found := strings.CutPrefix(s, "unpack "); found && status != "ok" {
			return fmt.Errorf("the git server did not accept the data: %s", status)
		}
		if why, found := strings.CutPrefix(s, "ng "); found {
			_, why, _ = strings.Cut(why, " ")
			return fmt.Errorf("the git server refused the update: %s", why)
		}
		accepted = accepted || strings.HasPrefix(s, "ok ")
	}
}
