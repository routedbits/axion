package image

import (
	"bytes"
	"errors"
	"io"
	"maps"
	"sync"
)

// Variables in the GRUB environment, see build/image/grub.cfg.
const (
	envDefault = "axion_default"  // slot to boot
	envTry     = "axion_try"      // slot to boot once instead
	envVersion = "axion_version_" // and the slot: what the boot menu shows
	envSerial  = "axion_serial"   // speed of the serial console, or nothing for the default
)

// DefaultBaud is the speed of the serial console, see build/image/grub-disk.cfg.
const DefaultBaud = 115200

// Bauds are the speeds that the boot loader and every serial port have.
var Bauds = []int{9600, 19200, 38400, 57600, 115200}

// EnvStore gives access to the GRUB environment on disk.
type EnvStore interface {
	Load() (Env, error)
	Save(Env) error
}

// Partition is an open partition.
type Partition interface {
	Disk
	io.Closer
	// Sync writes everything to the device, so that it is read back from there.
	Sync() error
	Size() (int64, error)
}

// headLen is how much of a slot is written last. Without it, no boot loader
// finds a file system there.
const headLen = 4096

// Slots manages the two system images on the disk.
type Slots struct {
	// Running is the slot that was booted, or "" when not running from disk.
	Running string
	Keys    Keys
	Env     EnvStore
	Open    func(label string, write bool) (Partition, error)

	mu sync.Mutex // one operation at a time; an upgrade takes minutes

	envMu  sync.Mutex // while the environment changes
	serial *string    // what it has, if known
}

// change changes variables in the GRUB environment, and leaves the others as they are now.
func (s *Slots) change(vars Env) error {
	s.envMu.Lock()
	defer s.envMu.Unlock()
	return s.changeLocked(vars)
}

func (s *Slots) changeLocked(vars Env) error {
	env, err := s.Env.Load()
	if err != nil {
		return err
	}
	old := maps.Clone(env)
	if maps.Copy(env, vars); maps.Equal(env, old) {
		return nil
	}
	return s.Env.Save(env)
}

// SetSerial sets the speed of the serial console for the next starts, of both slots.
// Nothing is the default.
func (s *Slots) SetSerial(speed string) error {
	if s.Running == "" {
		return nil // the ISO cannot remember it
	}
	s.envMu.Lock()
	defer s.envMu.Unlock()
	if s.serial != nil && *s.serial == speed {
		return nil // every commit comes here
	}
	s.serial = nil // unknown if this fails
	if err := s.changeLocked(Env{envSerial: speed}); err != nil {
		return err
	}
	s.serial = &speed
	return nil
}

// Slot is the state of a slot.
type Slot struct {
	Name     string    `json:"name"`
	Manifest *Manifest `json:"manifest,omitempty"`
	Error    string    `json:"error,omitempty"`
	// Failed tells why the image was not kept when it was tried.
	Failed  string `json:"failed,omitempty"`
	Running bool   `json:"running"`
	Default bool   `json:"default"`
	// Next is set if the slot will be tried at the next boot.
	Next bool `json:"next"`
	// Startable is set for complete images, even if their signature is not valid, such as after
	// the keys were replaced: the boot loader does not check it.
	Startable bool `json:"startable"`
}

// ErrNotInstalled is returned when the system runs from an ISO.
var ErrNotInstalled = errors.New("the system is not installed on a disk")

// ErrNoSlot is returned for names of slots that do not exist.
var ErrNoSlot = errors.New("the slots are a and b")

func (s *Slots) other() string {
	if s.Running == "a" {
		return "b"
	}
	return "a"
}

// List describes both slots. It reads all of their content, so that what it
// says about them is what is on the disk now.
func (s *Slots) List() ([]Slot, error) {
	if s.Running == "" {
		return []Slot{}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	env, err := s.Env.Load()
	if err != nil {
		return nil, err
	}
	out := []Slot{{Name: "a"}, {Name: "b"}}
	for i := range out {
		sl := &out[i]
		sl.Running, sl.Default, sl.Next = sl.Name == s.Running, sl.Name == env[envDefault], sl.Name == env[envTry]
		m, err := s.inspect(sl.Name, func(r io.ReaderAt, keys Keys) (*Manifest, error) {
			m, err := Verify(r, keys)
			sl.Startable = err == nil || errors.Is(err, errSignature) && complete(r)
			return m, err
		})
		if err != nil {
			sl.Error = err.Error()
		}
		sl.Manifest = m
	}
	return out, nil
}

func (s *Slots) inspect(slot string, read func(io.ReaderAt, Keys) (*Manifest, error)) (*Manifest, error) {
	p, err := s.Open(SlotLabel(slot), false)
	if err != nil {
		return nil, err
	}
	m, err := read(p, s.Keys)
	return m, errors.Join(err, p.Close())
}

// Upgrade writes a bundle to the unused slot and boots it once at the next
// start. It stays only if Confirm is called then. With stage, the slot is not
// booted before Boot selects it.
func (s *Slots) Upgrade(bundle io.Reader, stage bool) (*Manifest, error) {
	if s.Running == "" {
		return nil, ErrNotInstalled
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	env, err := s.Env.Load()
	if err != nil {
		return nil, err
	}
	if env[envDefault] != s.Running {
		return nil, errors.New("the running system is not confirmed yet, the other slot is still needed")
	}
	// About to be damaged.
	if err := s.change(Env{envTry: "", envVersion + s.other(): ""}); err != nil {
		return nil, err
	}
	m, err := s.write(s.other(), bundle)
	if err != nil {
		return nil, err
	}
	done := Env{envVersion + s.other(): m.Version}
	if !stage {
		done[envTry] = s.other()
	}
	return m, s.change(done)
}

func (s *Slots) write(slot string, bundle io.Reader) (*Manifest, error) {
	p, err := s.Open(SlotLabel(slot), true)
	if err != nil {
		return nil, err
	}
	m, err := writeVerified(p, bundle, s.Keys)
	return m, errors.Join(err, p.Close())
}

// flushEvery is how much of an image may wait in memory for the disk.
const flushEvery = 4 << 20

// flusher writes to the disk in between. Otherwise an image fills the memory
// of a small machine, which then has to read its programs again and again.
type flusher struct {
	io.Writer
	sync    func() error
	waiting int
}

func (f *flusher) Write(b []byte) (int, error) {
	n, err := f.Writer.Write(b)
	f.waiting += n
	if err == nil && f.waiting >= flushEvery {
		f.waiting, err = 0, f.sync()
	}
	return n, err
}

// writeVerified writes a bundle such that nobody can boot it, or read files in
// it, before it is verified: the boot loader does not check signatures. That
// also holds if the power fails in between.
func writeVerified(p Partition, bundle io.Reader, keys Keys) (*Manifest, error) {
	size, err := p.Size()
	if err != nil {
		return nil, err
	}
	if _, err := p.WriteAt(make([]byte, headLen), 0); err != nil {
		return nil, err
	}
	if err := p.Sync(); err != nil {
		return nil, err
	}
	head := make([]byte, headLen)
	n, err := io.ReadFull(bundle, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	head = head[:n]
	if err := copyLimited(&flusher{Writer: io.NewOffsetWriter(p, headLen), sync: p.Sync}, bundle, size-headLen); err != nil {
		return nil, err
	}
	if err := p.Sync(); err != nil {
		return nil, err
	}
	m, err := Verify(withHead{p, head}, keys)
	if err != nil {
		return nil, err
	}
	if _, err := p.WriteAt(head, 0); err != nil {
		return nil, err
	}
	if err := p.Sync(); err != nil {
		return nil, err
	}
	written := make([]byte, len(head))
	if _, err := p.ReadAt(written, 0); err != nil || !bytes.Equal(written, head) {
		return nil, errors.Join(errors.New("the disk does not keep what is written to it"), err)
	}
	return m, nil
}

// withHead is a partition whose beginning is still in memory.
type withHead struct {
	io.ReaderAt
	head []byte
}

func (w withHead) ReadAt(b []byte, off int64) (int, error) {
	if off >= int64(len(w.head)) {
		return w.ReaderAt.ReadAt(b, off)
	}
	n := copy(b, w.head[off:])
	if n == len(b) {
		return n, nil
	}
	more, err := w.ReaderAt.ReadAt(b[n:], off+int64(n))
	return n + more, err
}

func (s *Slots) try(slot string) error {
	env, err := s.Env.Load()
	if err != nil {
		return err
	}
	if env[envTry] == slot {
		return nil
	}
	return s.change(Env{envTry: slot})
}

// Rollback boots the other slot at the next start.
func (s *Slots) Rollback() (*Manifest, error) {
	if s.Running == "" {
		return nil, ErrNotInstalled
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.inspect(s.other(), Verify)
	if err != nil {
		return nil, err
	}
	return m, s.try(s.other())
}

// Boot selects the slot for the next start. Like after an upgrade, the other one
// must prove itself. Selecting the running one takes that back.
func (s *Slots) Boot(slot string) (*Manifest, error) {
	switch {
	case s.Running == "":
		return nil, ErrNotInstalled
	case slot != "a" && slot != "b":
		return nil, ErrNoSlot
	case slot != s.Running:
		return s.Rollback()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	env, err := s.Env.Load()
	if err != nil {
		return nil, err
	}
	if env[envDefault] != slot {
		return nil, errors.New("the running system is not confirmed yet, so the next start is up to the other slot")
	}
	m, err := s.inspect(slot, Verify)
	if err != nil {
		return nil, err
	}
	return m, s.try("")
}

// Confirmed tells whether the running slot is also the default.
func (s *Slots) Confirmed() (bool, error) {
	if s.Running == "" {
		return true, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	env, err := s.Env.Load()
	return env[envDefault] == s.Running, err
}

// Confirm makes the running slot the default.
func (s *Slots) Confirm() error {
	if s.Running == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	env, err := s.Env.Load()
	if err != nil || env[envDefault] == s.Running {
		return err
	}
	return s.change(Env{envDefault: s.Running})
}
