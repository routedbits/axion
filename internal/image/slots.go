package image

import (
	"crypto/ed25519"
	"errors"
	"io"
	"sync"
)

// Variables in the GRUB environment, see build/image/grub.cfg.
const (
	envDefault = "axion_default" // slot to boot
	envTry     = "axion_try"     // slot to boot once instead
)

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

// Slots manages the two system images on the disk.
type Slots struct {
	// Running is the slot that was booted, or "" when not running from disk.
	Running string
	Key     ed25519.PublicKey
	Env     EnvStore
	Open    func(label string, write bool) (Partition, error)

	mu sync.Mutex
}

// Slot is the state of a slot.
type Slot struct {
	Name     string    `json:"name"`
	Manifest *Manifest `json:"manifest,omitempty"`
	Error    string    `json:"error,omitempty"`
	Running  bool      `json:"running"`
	Default  bool      `json:"default"`
	// Next is set if the slot will be tried at the next boot.
	Next bool `json:"next"`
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
		m, err := s.inspect(sl.Name, Verify)
		if err != nil {
			sl.Error = err.Error()
		}
		sl.Manifest = m
	}
	return out, nil
}

func (s *Slots) inspect(slot string, read func(io.ReaderAt, ed25519.PublicKey) (*Manifest, error)) (*Manifest, error) {
	p, err := s.Open(SlotLabel(slot), false)
	if err != nil {
		return nil, err
	}
	m, err := read(p, s.Key)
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
	if err := s.try(""); err != nil { // about to be damaged
		return nil, err
	}
	if err := s.write(s.other(), bundle); err != nil {
		return nil, err
	}
	m, err := s.inspect(s.other(), Verify)
	if err != nil || stage {
		return m, err
	}
	return m, s.try(s.other())
}

func (s *Slots) write(slot string, bundle io.Reader) error {
	p, err := s.Open(SlotLabel(slot), true)
	if err != nil {
		return err
	}
	size, err := p.Size()
	if err == nil {
		err = copyLimited(io.NewOffsetWriter(p, 0), bundle, size)
	}
	if err == nil {
		err = p.Sync()
	}
	return errors.Join(err, p.Close())
}

func (s *Slots) try(slot string) error {
	env, err := s.Env.Load()
	if err != nil {
		return err
	}
	if env[envTry] == slot {
		return nil
	}
	env[envTry] = slot
	return s.Env.Save(env)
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
	env[envDefault] = s.Running
	return s.Env.Save(env)
}
