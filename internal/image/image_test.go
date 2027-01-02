package image

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"testing/iotest"
	"time"
)

var pub, priv, _ = ed25519.GenerateKey(rand.Reader)

// squash returns something that looks like a squashfs from the outside.
func squash(size int, fill byte) []byte {
	b := bytes.Repeat([]byte{fill}, size)
	binary.LittleEndian.PutUint32(b, squashMagic)
	binary.LittleEndian.PutUint64(b[squashSizeOff:], uint64(size))
	return b
}

func bundle(t *testing.T, version string, size int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := WriteBundle(&b, squash(size, version[0]), version, time.Unix(0, 0), priv); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestBundleRoundTrip(t *testing.T) {
	for _, size := range []int{superblockLen, 4096, 5000} {
		b := bundle(t, "1.2.3", size)
		// On a partition, a bundle is followed by whatever was there before.
		m, err := Verify(bytes.NewReader(append(b, "leftover"...)), Keys{pub})
		if err != nil || m.Version != "1.2.3" || m.Size%4096 != 0 {
			t.Errorf("size %d: %+v, %v", size, m, err)
		}
	}
}

func TestVerifyRejectsTampering(t *testing.T) {
	good := bundle(t, "1", 5000)
	change := func(at int) []byte {
		b := bytes.Clone(good)
		b[at] ^= 1
		return b
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	resized := bytes.Clone(good)
	binary.LittleEndian.PutUint64(resized[squashSizeOff:], 1<<50)
	longManifest := bytes.Clone(good)
	binary.LittleEndian.PutUint32(longManifest[8192+8:], 1<<30)
	tests := map[string]struct {
		data []byte
		key  Keys
		want string
	}{
		"payload":       {change(3000), Keys{pub}, "checksum"},
		"magic":         {change(0), Keys{pub}, "not a system image"},
		"manifest":      {change(8192 + 20), Keys{pub}, "signature"},
		"signature":     {change(len(good) - 1), Keys{pub}, "signature"},
		"trailer":       {change(8192), Keys{pub}, "not signed"},
		"other key":     {good, Keys{otherPub}, "signature"},
		"truncated":     {good[:6000], Keys{pub}, "incomplete"},
		"empty":         {nil, Keys{pub}, "read system image"},
		"absurd size":   {resized, Keys{pub}, "bad size"},
		"long manifest": {longManifest, Keys{pub}, "bad manifest"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(bytes.NewReader(tt.data), tt.key); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
		})
	}
	if err := WriteBundle(io.Discard, []byte("x"), "1", time.Now(), priv); err == nil {
		t.Error("signed garbage")
	}
	if err := WriteBundle(io.Discard, append(squash(4096, 1), 1), "1", time.Now(), priv); err == nil {
		t.Error("signed trailing data")
	}
}

func TestEnv(t *testing.T) {
	b, err := Env{"axion_default": "a", "axion_try": ""}.Bytes()
	if err != nil || len(b) != envSize {
		t.Fatal(len(b), err)
	}
	env, err := ParseEnv(b)
	if err != nil || len(env) != 2 || env["axion_default"] != "a" {
		t.Errorf("%v, %v", env, err)
	}
	for _, bad := range []Env{{"a": "x\ny"}, {"a": strings.Repeat("x", envSize)}} {
		if _, err := bad.Bytes(); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	if _, err := ParseEnv([]byte("x")); err == nil {
		t.Error("parsed garbage")
	}
}

func assets() fstest.MapFS {
	return fstest.MapFS{
		"boot.img":   {Data: bytes.Repeat([]byte{0xB0}, sector)},
		"core.img":   {Data: bytes.Repeat([]byte{0xC0}, 3*sector)},
		"esp.img":    {Data: []byte("esp file system")},
		"config.img": {Data: []byte("config file system")},
	}
}

func newDisk(t *testing.T, size int64) *os.File {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "disk"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	return f
}

func at(t *testing.T, r io.ReaderAt, off int64, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := r.ReadAt(b, off); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestInstall(t *testing.T) {
	const size = 1 << 30
	d := newDisk(t, size)
	b := bundle(t, "1", 5000)
	m, err := Install(d, size, assets(), bytes.NewReader(b), Keys{pub}, rand.Reader)
	if err != nil || m.Version != "1" {
		t.Fatal(m, err)
	}
	if got := at(t, d, offset(SlotLabel("a")), len(b)); !bytes.Equal(got, b) {
		t.Error("slot a does not hold the bundle")
	}
	if got := at(t, d, offset(LabelESP), 3); string(got) != "esp" {
		t.Errorf("ESP holds %q", got)
	}
	// The boot sector must load the core image, and that its remainder.
	if lba := binary.LittleEndian.Uint64(at(t, d, 0x5c, 8)); int64(lba)*sector != offset(LabelBIOS) {
		t.Errorf("boot sector points to %d", lba)
	}
	if lba := binary.LittleEndian.Uint64(at(t, d, offset(LabelBIOS)+500, 8)); int64(lba)*sector != offset(LabelBIOS)+sector {
		t.Errorf("core image points to %d", lba)
	}
	if _, err := exec.LookPath("sgdisk"); err != nil {
		t.Skip("sgdisk is not installed (make test)")
	}
	out, err := exec.Command("sgdisk", "-v", "-p", d.Name()).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "No problems found") {
		t.Errorf("sgdisk: %v\n%s", err, out)
	}
	for _, p := range layout {
		if !strings.Contains(string(out), p.label) {
			t.Errorf("no partition %s in\n%s", p.label, out)
		}
	}
}

func TestInstallErrors(t *testing.T) {
	const size = 1 << 30
	good := bundle(t, "1", 5000)
	without := func(name string) fstest.MapFS { a := assets(); delete(a, name); return a }
	tiny := assets()
	tiny["boot.img"] = &fstest.MapFile{Data: []byte("x")}
	huge := assets()
	huge["esp.img"] = &fstest.MapFile{Data: make([]byte, 36*mib+1)}
	tests := map[string]struct {
		size   int64
		assets fstest.MapFS
		bundle []byte
	}{
		"small disk":   {MinDiskSize - 1, assets(), good},
		"no boot.img":  {size, without("boot.img"), good},
		"no core.img":  {size, without("core.img"), good},
		"no esp.img":   {size, without("esp.img"), good},
		"bad boot.img": {size, tiny, good},
		"huge esp.img": {size, huge, good},
		"bad bundle":   {size, assets(), []byte("garbage")},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			d := newDisk(t, size)
			if _, err := Install(d, tt.size, tt.assets, bytes.NewReader(tt.bundle), Keys{pub}, rand.Reader); err == nil {
				t.Error("no error")
			}
			if string(at(t, d, sector, 8)) == "EFI PART" {
				t.Error("a failed installation looks complete")
			}
		})
	}
	if _, err := Install(newDisk(t, size), size, assets(), bytes.NewReader(good), Keys{pub}, iotest.ErrReader(errors.New("x"))); err == nil {
		t.Error("no randomness, no error")
	}
}

// memory is a machine's disk: two slots and an environment.
type memory struct {
	env   Env
	parts map[string]*memPart
}

type memPart struct {
	written func(n int) // called after each write
	synced  func()      // called after each sync
	data    []byte
	syncErr error
}

func (p *memPart) ReadAt(b []byte, off int64) (int, error) {
	return bytes.NewReader(p.data).ReadAt(b, off)
}
func (p *memPart) WriteAt(b []byte, off int64) (int, error) {
	n := copy(p.data[off:], b)
	if p.written != nil {
		p.written(n)
	}
	return n, nil
}
func (p *memPart) Close() error { return nil }
func (p *memPart) Sync() error {
	if p.synced != nil {
		p.synced()
	}
	return p.syncErr
}
func (p *memPart) Size() (int64, error) { return int64(len(p.data)), nil }

func (m *memory) Load() (Env, error) {
	if m.env == nil {
		return nil, errors.New("no environment")
	}
	c := Env{}
	for k, v := range m.env {
		c[k] = v
	}
	return c, nil
}
func (m *memory) Save(e Env) error { m.env = e; return nil }

// boot does what grub.cfg does.
func (m *memory) boot() *Slots {
	slot := m.env[envDefault]
	if t := m.env[envTry]; t != "" {
		slot = t
		m.env[envTry] = ""
	}
	return &Slots{Running: slot, Keys: Keys{pub}, Env: m, Open: func(label string, _ bool) (Partition, error) {
		p, ok := m.parts[label]
		if !ok {
			return nil, os.ErrNotExist
		}
		return p, nil
	}}
}

func newMachine(t *testing.T) *memory {
	t.Helper()
	part := func(content []byte) *memPart {
		p := &memPart{data: make([]byte, 32<<10)}
		copy(p.data, content)
		return p
	}
	return &memory{env: Env{envDefault: "a"}, parts: map[string]*memPart{"axion-a": part(bundle(t, "1", 5000)), "axion-b": part(nil)}}
}

func TestUpgradeIsKeptWhenConfirmed(t *testing.T) {
	m := newMachine(t)
	s := m.boot()
	if got, err := s.Upgrade(bytes.NewReader(bundle(t, "2", 9000)), false); err != nil || got.Version != "2" {
		t.Fatal(got, err)
	}
	s = m.boot()
	if ok, err := s.Confirmed(); s.Running != "b" || ok || err != nil {
		t.Fatalf("running %s, confirmed %v, %v", s.Running, ok, err)
	}
	if _, err := s.Upgrade(bytes.NewReader(nil), false); err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Errorf("the only good slot could be overwritten: %v", err)
	}
	if err := s.Confirm(); err != nil {
		t.Fatal(err)
	}
	if s = m.boot(); s.Running != "b" {
		t.Errorf("running %s", s.Running)
	}
	l, err := s.List()
	if err != nil || l[0].Manifest.Version != "1" || l[1].Manifest.Version != "2" || !l[1].Running || !l[1].Default || l[0].Default {
		t.Errorf("%+v, %v", l, err)
	}
	// The checksums are those of the files, and of what is on the disk now.
	for i, file := range [][]byte{bundle(t, "1", 5000), bundle(t, "2", 9000)} {
		if want := fmt.Sprintf("%x", sha256.Sum256(file)); l[i].Manifest.FileSHA256 != want {
			t.Errorf("slot %s: checksum %s, want %s", l[i].Name, l[i].Manifest.FileSHA256, want)
		}
	}
	m.parts["axion-b"].data[4000] ^= 1
	if l, err = s.List(); err != nil || l[1].Manifest != nil || !strings.Contains(l[1].Error, "checksum") || l[0].Error != "" {
		t.Errorf("a damaged slot is not reported: %+v, %v", l, err)
	}
}

func TestUpgradeFallsBackWhenNotConfirmed(t *testing.T) {
	m := newMachine(t)
	if _, err := m.boot().Upgrade(bytes.NewReader(bundle(t, "2", 5000)), false); err != nil {
		t.Fatal(err)
	}
	m.boot() // crashes
	if s := m.boot(); s.Running != "a" {
		t.Errorf("running %s", s.Running)
	}
}

func TestBadUpgradeIsNotBooted(t *testing.T) {
	damaged := bundle(t, "2", 5000)
	damaged[4000] ^= 1
	for name, b := range map[string][]byte{"damaged": damaged, "too large": bundle(t, "2", 40<<10), "truncated": damaged[:100]} {
		m := newMachine(t)
		m.env[envTry] = "b" // an earlier upgrade was waiting for a reboot
		s := m.boot()
		s.Running, m.env[envTry] = "a", "b"
		if _, err := s.Upgrade(bytes.NewReader(b), false); err == nil {
			t.Errorf("%s: accepted", name)
		}
		// Not only is it not selected: the boot loader cannot read it, whatever
		// somebody selects in its menu.
		if start := m.parts["axion-b"].data[:headLen]; !bytes.Equal(start, make([]byte, headLen)) {
			t.Errorf("%s: a file system is left in the slot", name)
		}
		if s := m.boot(); s.Running != "a" {
			t.Errorf("%s: booted", name)
		}
	}
	m := newMachine(t)
	m.parts["axion-b"].syncErr = errors.New("I/O error")
	if _, err := m.boot().Upgrade(bytes.NewReader(bundle(t, "2", 5000)), false); err == nil || m.env[envTry] != "" {
		t.Errorf("I/O error ignored: %v", err)
	}
}

// TestUnverifiedImageIsNeverReadable looks at the slot at each moment at which
// the power could fail.
func TestUnverifiedImageIsNeverReadable(t *testing.T) {
	m := newMachine(t)
	p := m.parts["axion-b"]
	copy(p.data, bundle(t, "1", 5000))
	good := bundle(t, "2", 9000)
	readable := 0
	p.written = func(int) {
		if !bytes.Equal(p.data[:headLen], make([]byte, headLen)) {
			readable++
			if !bytes.Equal(p.data[:len(good)], good) {
				t.Error("the slot is readable before all of it is there")
			}
		}
	}
	s := m.boot()
	if _, err := s.Upgrade(iotest.OneByteReader(bytes.NewReader(good)), false); err != nil {
		t.Fatal(err)
	}
	if readable != 1 {
		t.Errorf("readable after %d writes", readable)
	}
	if got := m.env[envVersion+"b"]; got != "2" {
		t.Errorf("the boot menu shows %q", got)
	}
	p.written = nil
	if _, err := s.Upgrade(bytes.NewReader(bundle(t, "3", 9000)[:7000]), false); err == nil || m.env[envVersion+"b"] != "" {
		t.Errorf("err = %v, the boot menu still shows %q", err, m.env[envVersion+"b"])
	}
}

// Small machines do not have the memory for a whole image.
func TestImageDoesNotWaitInMemory(t *testing.T) {
	m := newMachine(t)
	p := m.parts["axion-b"]
	p.data = make([]byte, 32<<20)
	waiting, most := 0, 0
	p.synced = func() { waiting = 0 }
	p.written = func(n int) { waiting += n; most = max(most, waiting) }
	if _, err := m.boot().Upgrade(bytes.NewReader(bundle(t, "2", 20<<20)), false); err != nil {
		t.Fatal(err)
	}
	if most > 5<<20 {
		t.Errorf("%d MB waited for the disk", most>>20)
	}
	// The kernel reports such an error only once.
	m = newMachine(t)
	p = m.parts["axion-b"]
	p.data = make([]byte, 32<<20)
	syncs := 0
	p.synced = func() {
		p.syncErr = nil
		if syncs++; syncs == 2 {
			p.syncErr = errors.New("I/O error")
		}
	}
	if _, err := m.boot().Upgrade(bytes.NewReader(bundle(t, "3", 20<<20)), false); err == nil || !strings.Contains(err.Error(), "I/O error") {
		t.Errorf("err = %v", err)
	}
}

func TestRollback(t *testing.T) {
	m := newMachine(t)
	s := m.boot()
	if _, err := s.Rollback(); err == nil {
		t.Error("rolled back to an empty slot")
	}
	copy(m.parts["axion-b"].data, bundle(t, "0", 5000))
	if got, err := s.Rollback(); err != nil || got.Version != "0" {
		t.Fatal(got, err)
	}
	if l, _ := s.List(); !l[1].Next {
		t.Errorf("%+v", l)
	}
	if s = m.boot(); s.Running != "b" {
		t.Errorf("running %s", s.Running)
	}
}

func TestStagedImageWaits(t *testing.T) {
	m := newMachine(t)
	s := m.boot()
	if got, err := s.Upgrade(bytes.NewReader(bundle(t, "2", 5000)), true); err != nil || got.Version != "2" {
		t.Fatal(got, err)
	}
	if s = m.boot(); s.Running != "a" {
		t.Fatal("a staged image was booted")
	}
	next := func(slot, version string) {
		t.Helper()
		if got, err := s.Boot(slot); err != nil || got.Version != version {
			t.Fatal(got, err)
		}
	}
	next("b", "2")
	next("a", "1") // changed their mind
	if s = m.boot(); s.Running != "a" {
		t.Fatal("still boots the other slot")
	}
	next("b", "2")
	if s = m.boot(); s.Running != "b" {
		t.Fatal("does not boot the other slot")
	}
	if _, err := s.Boot("b"); err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Errorf("err = %v", err)
	}
	if s = m.boot(); s.Running != "a" {
		t.Error("kept without having been confirmed")
	}
	if _, err := s.Boot("c"); !errors.Is(err, ErrNoSlot) {
		t.Errorf("err = %v", err)
	}
	copy(m.parts["axion-b"].data, make([]byte, 100))
	if _, err := s.Boot("b"); err == nil || m.env[envTry] != "" {
		t.Errorf("a damaged slot is booted (%v)", err)
	}
}

func TestSlotsReportProblems(t *testing.T) {
	m := newMachine(t)
	delete(m.parts, "axion-b")
	s := m.boot()
	if l, err := s.List(); err != nil || l[1].Error == "" || l[1].Manifest != nil {
		t.Errorf("%+v, %v", l, err)
	}
	if _, err := s.Upgrade(bytes.NewReader(nil), false); err == nil {
		t.Error("wrote to a missing partition")
	}
	m.env = nil
	_, e1 := s.List()
	_, e2 := s.Upgrade(nil, false)
	_, e3 := s.Confirmed()
	if e1 == nil || e2 == nil || e3 == nil || s.Confirm() == nil {
		t.Error("missing environment ignored")
	}
}

// TestStartable: an image that was signed with an earlier key is not accepted any more, but it
// would start. A damaged one would not, whatever its signature.
func TestStartable(t *testing.T) {
	m := newMachine(t)
	s := m.boot()
	if l, err := s.List(); err != nil || !l[0].Startable || l[1].Startable {
		t.Errorf("one image: %+v, %v", l, err)
	}
	s.Keys = Keys{make([]byte, ed25519.PublicKeySize)}
	if l, err := s.List(); err != nil || !l[0].Startable || l[0].Manifest != nil || !strings.Contains(l[0].Error, "signature") {
		t.Errorf("with another key: %+v, %v", l, err)
	}
	if _, err := s.Boot("a"); err == nil {
		t.Error("an image without a valid signature can be selected")
	}
	m.parts["axion-a"].data[4000] ^= 1
	if l, err := s.List(); err != nil || l[0].Startable {
		t.Errorf("damaged: %+v, %v", l, err)
	}
}

func TestLiveSystemHasNoSlots(t *testing.T) {
	s := &Slots{}
	l, err := s.List()
	ok, err2 := s.Confirmed()
	if len(l) != 0 || err != nil || !ok || err2 != nil || s.Confirm() != nil {
		t.Error("live system is not a neutral case")
	}
	_, e1 := s.Upgrade(nil, false)
	_, e2 := s.Rollback()
	if _, err := s.Boot("a"); !errors.Is(err, ErrNotInstalled) {
		t.Error(err)
	}
	if !errors.Is(e1, ErrNotInstalled) || !errors.Is(e2, ErrNotInstalled) {
		t.Error(e1, e2)
	}
}

// during runs something while a file is read.
type during struct {
	io.Reader
	do func()
}

func (d *during) Read(b []byte) (int, error) {
	if d.do != nil {
		d.do()
		d.do = nil
	}
	return d.Reader.Read(b)
}

// TestSerialSpeed: an upgrade takes minutes and must not lose what is set meanwhile.
func TestSerialSpeed(t *testing.T) {
	m := newMachine(t)
	s := m.boot()
	set := func(speed string) {
		t.Helper()
		if err := s.SetSerial(speed); err != nil || m.env[envSerial] != speed {
			t.Errorf("%q, %v, want %s", m.env[envSerial], err, speed)
		}
	}
	set("19200")
	if _, err := s.Upgrade(&during{bytes.NewReader(bundle(t, "2", 9000)), func() { set("9600") }}, false); err != nil {
		t.Fatal(err)
	}
	if m.env[envSerial] != "9600" || m.env[envTry] != "b" || m.env[envVersion+"b"] != "2" {
		t.Errorf("%v", m.env)
	}
	s = m.boot() // after an upgrade
	set("9600")
	set("")
	if err := (&Slots{}).SetSerial("9600"); err != nil {
		t.Errorf("from the ISO: %v", err)
	}
}
