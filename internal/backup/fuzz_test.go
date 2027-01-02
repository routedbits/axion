package backup

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/routedbits/axion/test/fuzz"
)

func FuzzServer(f *testing.F) {
	f.Add(packet(noObject+" capabilities^{}\x00report-status") + "0000")
	f.Add(packet(strings.Repeat("a", 40)+" refs/heads/main\x00report-status") + "0000")
	f.Add(packet("unpack ok") + packet("ok refs/heads/main") + "0000")
	f.Fuzz(func(t *testing.T, in string) {
		fuzz.Limit(t)
		if head, _, err := readHead(strings.NewReader(in), "main"); err == nil && head != "" && len(head) != len(noObject) {
			t.Fatalf("head %q", head)
		}
		if err := readReport(strings.NewReader(in)); err == nil && !strings.Contains(in, "ok ") {
			t.Fatal("accepted without a word of the server")
		}
	})
}

// answer is what a server sends for a commit in a repository with a README.
func answer() (id, in string) {
	var p pack
	other := []dirEntry{{mode: "100644", name: "README", id: rawName(p.add(objBlob, []byte("x")))}}
	id = p.commit(revision{dir: "edge1", tree: p.tree(blobs{file: blobOf("text")}), author: "x", host: "y", message: "z"}, other, "")
	return id, packet("shallow "+id) + "0000" + packet("NAK\n") + string(p.bytes())
}

func FuzzRepository(f *testing.F) {
	id, in := answer()
	f.Add([]byte(in))
	f.Add([]byte(packet("ERR upload-pack: not our ref " + id)))
	f.Fuzz(func(t *testing.T, in []byte) {
		fuzz.Limit(t)
		l, trees, err := readTop(bytes.NewReader(in), id)
		if err != nil {
			return
		}
		// Whatever else was sent, the names are checksums.
		if len(l) != 2 || l[0].name != "README" || l[1].name != "edge1" {
			t.Fatalf("got %+v", l)
		}
		_, _ = readTree(trees, l[1].id)
	})
}

func FuzzDelta(f *testing.F) {
	base := []byte("0123456789")
	f.Add([]byte{10, 5, 0x91, 2, 3, 2, 'a', 'b'}) // three bytes from the second on, and two new ones
	f.Fuzz(func(t *testing.T, delta []byte) {
		fuzz.Limit(t)
		if b, err := applyDelta(base, delta); err == nil && len(b) > maxKept {
			t.Fatalf("%d bytes", len(b))
		}
	})
}

func TestDelta(t *testing.T) {
	base := []byte("0123456789")
	if b, err := applyDelta(base, []byte{10, 5, 0x91, 2, 3, 2, 'a', 'b'}); err != nil || string(b) != "234ab" {
		t.Errorf("%q, %v", b, err)
	}
	for name, delta := range map[string][]byte{
		"another base": {9, 1, 1, 'a'}, "too short": {10, 5, 1, 'a'}, "too long": {10, 1, 2, 'a', 'b'}, "past the end": {10, 5, 0x91, 8, 5},
		"offset": {10, 5, 0x91, 99, 5}, "nothing to do": {10, 1, 0}, "cut off": {10, 5, 5, 'a'}, "no sizes": {},
	} {
		if b, err := applyDelta(base, delta); err == nil {
			t.Errorf("%s: %q", name, b)
		}
	}
}

// TestTooManyDirectories: tiny ones take few bytes on the wire, but much more in
// memory, which is what the limit is about.
func TestTooManyDirectories(t *testing.T) {
	const n = maxKept/overhead + 1
	in := binary.BigEndian.AppendUint32([]byte("PACK\x00\x00\x00\x02"), n)
	z := zlib.NewWriter(io.Discard)
	for i := range uint32(n) {
		var b bytes.Buffer
		z.Reset(&b)
		_, _ = z.Write(binary.BigEndian.AppendUint32(nil, i))
		_ = z.Close()
		in = append(append(in, objTree<<4|4), b.Bytes()...)
	}
	if _, _, err := readPack(bufio.NewReader(bytes.NewReader(in))); !errors.Is(err, errBig) {
		t.Errorf("err = %v", err)
	}
}
