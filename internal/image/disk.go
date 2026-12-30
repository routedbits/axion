package image

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"unicode/utf16"
)

const (
	sector     = 512
	mib        = 1 << 20
	gptEntries = 128
	entrySize  = 128
	// gptSectors is the size of the partition entries.
	gptSectors = gptEntries * entrySize / sector
)

// Partition labels.
const (
	LabelBIOS   = "axion-bios"
	LabelESP    = "axion-esp"
	LabelConfig = "axion-config"
	labelSlot   = "axion-" // followed by the slot name
)

// SlotLabel returns the partition label of a slot.
func SlotLabel(slot string) string { return labelSlot + slot }

type partition struct {
	label string
	typ   guid
	size  int64 // bytes, a multiple of 1 MiB
}

// guid is in on-disk byte order.
type guid [16]byte

func parseGUID(a uint32, b, c uint16, d uint64) (g guid) {
	binary.LittleEndian.PutUint32(g[0:], a)
	binary.LittleEndian.PutUint16(g[4:], b)
	binary.LittleEndian.PutUint16(g[6:], c)
	binary.BigEndian.PutUint64(g[8:], d)
	return g
}

var (
	typeBIOS  = parseGUID(0x21686148, 0x6449, 0x6E6F, 0x744E656564454649)
	typeESP   = parseGUID(0xC12A7328, 0xF81F, 0x11D2, 0xBA4B00A0C93EC93B)
	typeLinux = parseGUID(0x0FC63DAF, 0x8483, 0x4772, 0x8E793D69D8477DE4)
)

// The partition numbers are known to grub.cfg.
var layout = []partition{
	{LabelBIOS, typeBIOS, 1 * mib},
	{LabelESP, typeESP, 36 * mib},
	{SlotLabel("a"), typeLinux, 128 * mib},
	{SlotLabel("b"), typeLinux, 128 * mib},
	{LabelConfig, typeLinux, 64 * mib},
}

// offset returns the start of a partition in bytes.
func offset(label string) int64 {
	at := int64(mib)
	for _, p := range layout {
		if p.label == label {
			break
		}
		at += p.size
	}
	return at
}

// MinDiskSize is the smallest disk that the system can be installed on.
var MinDiskSize = offset("") + mib

// writeGPT writes the protective MBR and both copies of the partition table.
func writeGPT(w io.WriterAt, diskSize int64, bootCode []byte, random io.Reader) error {
	sectors := uint64(diskSize / sector)
	ids := make([]byte, 16*(len(layout)+1))
	if _, err := io.ReadFull(random, ids); err != nil {
		return err
	}
	for i := 0; i < len(ids); i += 16 { // RFC 4122 version 4
		ids[i+7] = ids[i+7]&0x0f | 0x40
		ids[i+8] = ids[i+8]&0x3f | 0x80
	}

	entries := make([]byte, gptEntries*entrySize)
	for i, p := range layout {
		e := entries[i*entrySize:]
		copy(e, p.typ[:])
		copy(e[16:], ids[16*(i+1):16*(i+2)])
		first := offset(p.label) / sector
		binary.LittleEndian.PutUint64(e[32:], uint64(first))
		binary.LittleEndian.PutUint64(e[40:], uint64(first+p.size/sector-1))
		for j, u := range utf16.Encode([]rune(p.label)) {
			binary.LittleEndian.PutUint16(e[56+2*j:], u)
		}
	}
	header := func(self, other, table uint64) []byte {
		h := make([]byte, sector)
		copy(h, "EFI PART\x00\x00\x01\x00")
		binary.LittleEndian.PutUint32(h[12:], 92)
		binary.LittleEndian.PutUint64(h[24:], self)
		binary.LittleEndian.PutUint64(h[32:], other)
		binary.LittleEndian.PutUint64(h[40:], 2+gptSectors)         // first usable
		binary.LittleEndian.PutUint64(h[48:], sectors-gptSectors-2) // last usable
		copy(h[56:], ids[:16])
		binary.LittleEndian.PutUint64(h[72:], table)
		binary.LittleEndian.PutUint32(h[80:], gptEntries)
		binary.LittleEndian.PutUint32(h[84:], entrySize)
		binary.LittleEndian.PutUint32(h[88:], crc32.ChecksumIEEE(entries))
		binary.LittleEndian.PutUint32(h[16:], crc32.ChecksumIEEE(h[:92]))
		return h
	}

	mbr := make([]byte, sector)
	copy(mbr[:440], bootCode)
	copy(mbr[446:], []byte{0, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF})
	binary.LittleEndian.PutUint32(mbr[454:], 1)
	binary.LittleEndian.PutUint32(mbr[458:], uint32(min(sectors-1, 0xFFFFFFFF)))
	mbr[510], mbr[511] = 0x55, 0xAA

	last := sectors - 1
	for _, c := range []struct {
		at   uint64
		data []byte
	}{
		{0, mbr}, {1, header(1, last, 2)}, {2, entries},
		{last - gptSectors, entries}, {last, header(last, 1, last-gptSectors)},
	} {
		if _, err := w.WriteAt(c.data, int64(c.at)*sector); err != nil {
			return err
		}
	}
	return nil
}

// embedGRUB returns GRUB's boot sector and core image, patched to find each
// other. This is what grub-bios-setup does.
func embedGRUB(bootImg, core []byte) ([]byte, []byte, error) {
	const (
		kernelSector = 0x5c        // in the boot sector: where the core image starts
		blockList    = sector - 12 // in the core image: where the rest of it starts
	)
	if len(bootImg) != sector || len(core) <= sector || int64(len(core)) > layout[0].size {
		return nil, nil, errors.New("boot loader images have an unexpected size")
	}
	start := uint64(offset(LabelBIOS) / sector)
	bootImg, core = bytes.Clone(bootImg), bytes.Clone(core)
	binary.LittleEndian.PutUint64(bootImg[kernelSector:], start)
	binary.LittleEndian.PutUint64(core[blockList:], start+1)
	return bootImg, core, nil
}

// Disk is an open disk or disk image.
type Disk interface {
	io.ReaderAt
	io.WriterAt
}

// Install writes a complete system to a disk, destroying what is on it. assets
// holds the boot loader and the initial file systems, bundle the system image.
func Install(d Disk, diskSize int64, assets fs.FS, bundle io.Reader, key ed25519.PublicKey, random io.Reader) (*Manifest, error) {
	if diskSize < MinDiskSize {
		return nil, fmt.Errorf("disk is too small: need at least %d MiB", MinDiskSize/mib)
	}
	bootImg, err := fs.ReadFile(assets, "boot.img")
	if err != nil {
		return nil, err
	}
	core, err := fs.ReadFile(assets, "core.img")
	if err != nil {
		return nil, err
	}
	if bootImg, core, err = embedGRUB(bootImg, core); err != nil {
		return nil, err
	}
	// The partition table comes last, so an interrupted installation never
	// looks like a complete one.
	if _, err := d.WriteAt(make([]byte, mib), 0); err != nil {
		return nil, err
	}
	if _, err := d.WriteAt(core, offset(LabelBIOS)); err != nil {
		return nil, err
	}
	for name, label := range map[string]string{"esp.img": LabelESP, "config.img": LabelConfig} {
		f, err := assets.Open(name)
		if err != nil {
			return nil, err
		}
		err = writePartition(d, label, f)
		if err := errors.Join(err, f.Close()); err != nil {
			return nil, err
		}
	}
	if _, err := d.WriteAt(make([]byte, trailerAlign), offset(SlotLabel("b"))); err != nil {
		return nil, err
	}
	a := SlotLabel("a")
	if err := writePartition(d, a, bundle); err != nil {
		return nil, err
	}
	m, err := Verify(io.NewSectionReader(d, offset(a), partSize(a)), key)
	if err != nil {
		return nil, err
	}
	return m, writeGPT(d, diskSize, bootImg, random)
}

func partSize(label string) int64 {
	for _, p := range layout {
		if p.label == label {
			return p.size
		}
	}
	return 0
}

func writePartition(d io.WriterAt, label string, r io.Reader) error {
	return copyLimited(io.NewOffsetWriter(d, offset(label)), r, partSize(label))
}

var errTooLarge = errors.New("image is larger than the partition")

func copyLimited(w io.Writer, r io.Reader, limit int64) error {
	n, err := io.CopyBuffer(struct{ io.Writer }{w}, struct{ io.Reader }{io.LimitReader(r, limit)}, make([]byte, 256<<10))
	if err != nil {
		return err
	}
	if n == limit {
		if extra, _ := io.CopyN(io.Discard, r, 1); extra > 0 {
			return errTooLarge
		}
	}
	return nil
}
