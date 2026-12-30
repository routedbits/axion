// Package image handles system images: signed bundles, the disk layout, the
// boot loader environment and the A/B slots.
package image

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// A bundle is a squashfs followed by a trailer:
//
//	squashfs, padded to 4 KiB | magic | uint32 length | manifest (JSON) | signature
//
// The squashfs comes first so that a bundle can be written to a partition as
// it is: GRUB and the kernel read the file system and ignore the rest. The
// superblock tells where the trailer starts.
const (
	bundleMagic   = "AXIONBDL"
	trailerAlign  = 4096
	maxManifest   = 64 << 10
	squashMagic   = 0x73717368
	squashSizeOff = 40 // bytes_used in the superblock
	superblockLen = 96
)

// Manifest describes a bundle.
type Manifest struct {
	Version string    `json:"version"`
	Built   time.Time `json:"built"`
	Size    int64     `json:"size"` // of the padded squashfs
	SHA256  string    `json:"sha256"`
}

func payloadSize(superblock []byte) (int64, error) {
	if len(superblock) < superblockLen || binary.LittleEndian.Uint32(superblock) != squashMagic {
		return 0, errors.New("not a system image")
	}
	used := binary.LittleEndian.Uint64(superblock[squashSizeOff:])
	if used < superblockLen || used > 1<<40 {
		return 0, errors.New("system image has a bad size")
	}
	return int64(used+trailerAlign-1) / trailerAlign * trailerAlign, nil
}

// WriteBundle signs a squashfs.
func WriteBundle(w io.Writer, squashfs []byte, version string, built time.Time, key ed25519.PrivateKey) error {
	size, err := payloadSize(squashfs)
	if err != nil {
		return err
	}
	if int64(len(squashfs)) > size {
		return errors.New("data after the end of the file system")
	}
	payload := append(bytes.Clone(squashfs), make([]byte, size-int64(len(squashfs)))...)
	sum := sha256.Sum256(payload)
	manifest, err := json.Marshal(Manifest{version, built.UTC(), size, hex.EncodeToString(sum[:])})
	if err != nil {
		return err
	}
	var trailer bytes.Buffer
	trailer.WriteString(bundleMagic)
	trailer.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(manifest))))
	trailer.Write(manifest)
	trailer.Write(ed25519.Sign(key, manifest))
	_, err1 := w.Write(payload)
	_, err2 := w.Write(trailer.Bytes())
	return errors.Join(err1, err2)
}

// ReadManifest returns the manifest of a bundle after checking its signature,
// but not the content.
func ReadManifest(r io.ReaderAt, key ed25519.PublicKey) (*Manifest, error) {
	sb := make([]byte, superblockLen)
	if _, err := r.ReadAt(sb, 0); err != nil {
		return nil, fmt.Errorf("read system image: %w", err)
	}
	size, err := payloadSize(sb)
	if err != nil {
		return nil, err
	}
	head := make([]byte, len(bundleMagic)+4)
	if _, err := r.ReadAt(head, size); err != nil || string(head[:len(bundleMagic)]) != bundleMagic {
		return nil, errors.New("system image is incomplete or not signed")
	}
	n := binary.LittleEndian.Uint32(head[len(bundleMagic):])
	if n > maxManifest {
		return nil, errors.New("system image has a bad manifest")
	}
	body := make([]byte, int(n)+ed25519.SignatureSize)
	if _, err := r.ReadAt(body, size+int64(len(head))); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read system image: %w", err)
	}
	raw, sig := body[:n], body[n:]
	if !ed25519.Verify(key, raw, sig) {
		return nil, errors.New("signature of the system image is not valid")
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m.Size != size {
		return nil, errors.New("system image does not match its manifest")
	}
	return &m, nil
}

// Verify checks signature and content of a bundle.
func Verify(r io.ReaderAt, key ed25519.PublicKey) (*Manifest, error) {
	m, err := ReadManifest(r, key)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(r, 0, m.Size)); err != nil {
		return nil, fmt.Errorf("read system image: %w", err)
	}
	if hex.EncodeToString(h.Sum(nil)) != m.SHA256 {
		return nil, errors.New("checksum of the system image is wrong")
	}
	return m, nil
}
