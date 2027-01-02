package platform

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/image"
)

// gaveUp returns what the other slot has left behind: why it was not kept.
func (m *Machine) gaveUp() *api.FailedVersion {
	r, err := os.Open(m.Trial)
	if err != nil {
		return nil // usual
	}
	defer func() { _ = r.Close() }()
	var f api.FailedVersion
	if json.NewDecoder(io.LimitReader(r, 16*maxReason)).Decode(&f) != nil || f.Slot == m.Slot {
		return nil // or it was started again and is kept now
	}
	return &f
}

// maxReason is in bytes. Every login shows the reason.
const maxReason = 300

// GaveUp remembers why this version is not kept, for the previous one.
func (m *Machine) GaveUp(reason string) error {
	if len(reason) > maxReason {
		reason = strings.ToValidUTF8(reason[:maxReason], "") + "..."
	}
	b, err := json.Marshal(api.FailedVersion{Slot: m.Slot, Version: m.Version, Time: time.Now().UTC(), Reason: reason})
	if err != nil {
		return err
	}
	return engine.WriteFileAtomic(m.Trial, b, 0o600)
}

// forget removes what GaveUp has written.
func (m *Machine) forget() {
	if m.Trial == "" {
		return
	}
	if err := os.Remove(m.Trial); err != nil && !errors.Is(err, os.ErrNotExist) && m.Log != nil {
		m.Log.Warn("cannot remove the result of an earlier upgrade", "error", err)
	}
}

// Slots implements api.Platform.
func (m *Machine) Slots() ([]image.Slot, error) {
	l, err := m.System.Slots()
	if f := m.gaveUp(); f != nil {
		for i := range l {
			if l[i].Name == f.Slot && !l[i].Running {
				l[i].Failed = f.Reason
			}
		}
	}
	return l, err
}

// Upgrade implements api.Platform. The slot has something else now.
func (m *Machine) Upgrade(r io.Reader, o api.UpgradeOptions) (*image.Manifest, error) {
	x, err := m.System.Upgrade(r, o)
	if err == nil {
		m.forget()
	}
	return x, err
}

// BootSlot implements api.Platform. Who selects the running slot does not want the other one.
func (m *Machine) BootSlot(slot string) (*image.Manifest, error) {
	x, err := m.System.BootSlot(slot)
	if err == nil && slot == m.Slot {
		m.forget()
	}
	return x, err
}

// Confirm keeps this version.
func (m *Machine) Confirm() error {
	err := m.System.Confirm()
	if err == nil {
		m.forget()
	}
	return err
}
