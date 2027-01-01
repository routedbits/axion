package platform

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/routedbits/axion/internal/hardware"
)

// vault counts who asks for serial numbers.
type vault struct {
	System
	asked int
	err   error
}

func (v *vault) Serials() (hardware.Serials, error) {
	v.asked++
	return hardware.Serials{Machine: "S1"}, v.err
}

func TestHardware(t *testing.T) {
	sys, v := t.TempDir(), &vault{}
	dir := filepath.Join(sys, "class/dmi/id")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"sys_vendor", "board_vendor", "chassis_vendor", "bios_version", "product_serial"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("ACME\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m := &Machine{System: v, Sys: sys, Proc: "/proc"}
	if h, err := m.Hardware(false); err != nil || h.Machine.Manufacturer != "ACME" || h.Machine.Serial != "" || h.Memory == 0 || v.asked != 0 {
		t.Errorf("%+v, %v, asked %d times", h, err, v.asked)
	}
	if h, err := m.Hardware(true); err != nil || h.Machine.Serial != "S1" {
		t.Errorf("%+v, %v", h, err)
	}
	v.err = errors.New("the other process is gone")
	if h, err := m.Hardware(true); err != nil || h.Machine.Manufacturer != "ACME" {
		t.Errorf("nothing without serial numbers: %+v, %v", h, err)
	}
	// What belongs to the host stays there.
	m.Container, v.asked = true, 0
	h, err := m.Hardware(true)
	if none := (hardware.Part{}); err != nil || h.Machine != none || h.Board != none || h.Chassis != none || h.Firmware != (hardware.Firmware{}) || len(h.Cards) != 0 || v.asked != 0 {
		t.Errorf("in a container: %+v, %v, asked %d times", h, err, v.asked)
	}
	if i, err := m.Info(); err != nil || i.Machine != (hardware.Identity{}) {
		t.Errorf("in a container: %+v, %v", i.Machine, err)
	}
	if s, err := (&Root{Sys: sys}).Serials(); err != nil || s.Machine != "ACME" {
		t.Errorf("%+v, %v", s, err)
	}
	if s, err := (&Root{Sys: sys, Stop: func() {}}).Serials(); !errors.Is(err, ErrContainer) || s != (hardware.Serials{}) {
		t.Errorf("in a container: %+v, %v", s, err)
	}
}
