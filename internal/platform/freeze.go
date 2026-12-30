package platform

import (
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/guest"
)

// Of linux/fs.h.
const (
	ioctlFreeze = 0xc0045877
	ioctlThaw   = 0xc0045878
)

// setFrozen stops or continues writing to the file system of a directory.
func setFrozen(dir string, frozen bool) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	request := uint(ioctlThaw)
	if frozen {
		request = ioctlFreeze
	}
	return unix.IoctlSetInt(int(f.Fd()), request, 0)
}

// Freeze implements System. It ends by itself, whatever happens to the daemon
// or the host: nothing can be saved meanwhile.
func (m *Root) Freeze() (int, error) {
	if m.Stop != nil {
		return 0, ErrContainer
	}
	m.freezing.Lock()
	defer m.freezing.Unlock()
	switch err := m.freezer(m.Config, true); {
	case errors.Is(err, unix.EOPNOTSUPP):
		return 0, nil // in memory, when started from the ISO
	case errors.Is(err, unix.EBUSY):
		return 0, errors.New("the disk is frozen already")
	case err != nil:
		return 0, fmt.Errorf("freeze: %w", err)
	}
	m.thaw = time.AfterFunc(guest.FreezeLimit, func() { _, _ = m.Thaw() })
	return 1, nil
}

// Thaw implements System. It does nothing if nothing is frozen.
func (m *Root) Thaw() (int, error) {
	if m.Stop != nil {
		return 0, ErrContainer
	}
	m.freezing.Lock()
	defer m.freezing.Unlock()
	if m.thaw != nil {
		m.thaw.Stop()
		m.thaw = nil
	}
	switch err := m.freezer(m.Config, false); {
	case errors.Is(err, unix.EINVAL), errors.Is(err, unix.EOPNOTSUPP), errors.Is(err, unix.ENOTTY):
		return 0, nil
	case err != nil:
		return 0, fmt.Errorf("thaw: %w", err)
	}
	return 1, nil
}

func (m *Root) freezer(dir string, frozen bool) error {
	if m.freezeFunc != nil {
		return m.freezeFunc(dir, frozen)
	}
	return setFrozen(dir, frozen)
}
