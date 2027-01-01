package platform

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/routedbits/axion/internal/image"
	"golang.org/x/sys/unix"
)

var baudBits = map[int]uint32{9600: unix.B9600, 19200: unix.B19200, 38400: unix.B38400, 57600: unix.B57600, 115200: unix.B115200}

const serialPort = "ttyS0"

// SetSerialSpeed implements System. Messages of the kernel have the speed of the terminal.
// Only a commit that changes the speed fails if it cannot be set. A broken port or boot
// partition must not keep anything else from being configured.
func (m *Root) SetSerialSpeed(baud int) error {
	m.serialMu.Lock()
	defer m.serialMu.Unlock()
	err := m.setSerialSpeed(baud)
	if err != nil {
		if baud != 0 && m.serial != nil && *m.serial != baud {
			return err
		}
		if m.Log != nil {
			m.Log.Warn("cannot set the speed of the serial console", "error", err)
		}
	}
	m.serial = &baud
	return nil
}

func (m *Root) setSerialSpeed(baud int) error {
	if m.Stop != nil {
		if baud != 0 {
			return ErrContainer
		}
		return nil
	}
	if baud == 0 {
		// Whoever recovers the router sees the boot menu at this speed.
		baud = cmp.Or(m.RecoveryBaud, image.DefaultBaud)
	}
	bits, ok := baudBits[baud]
	if !ok {
		return fmt.Errorf("no speed of a serial port: %d", baud)
	}
	remembered := ""
	if baud != image.DefaultBaud {
		remembered = strconv.Itoa(baud)
	}
	return errors.Join(m.setBaud(bits), m.SlotSet.SetSerial(remembered))
}

// BootBaud returns the speed that the kernel was started with, or 0.
func BootBaud(proc string) int {
	b, _ := os.ReadFile(filepath.Join(proc, "cmdline")) // always there
	for _, f := range strings.Fields(string(b)) {
		if speed, ok := strings.CutPrefix(f, "console="+serialPort+","); ok {
			if n, err := strconv.Atoi(speed); err == nil && baudBits[n] != 0 {
				return n
			}
		}
	}
	return 0
}

func (m *Root) setBaud(bits uint32) error {
	// Linux has the device without a port as well, with type 0.
	kind, err := os.ReadFile(filepath.Join(m.Sys, "class/tty", serialPort, "type"))
	if err != nil || strings.TrimSpace(string(kind)) == "0" {
		return nil //nolint:nilerr // without a port, there is nothing to set
	}
	fd, err := unix.Open(filepath.Join(m.Dev, serialPort), unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("serial port: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	t, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return fmt.Errorf("serial port: %w", err)
	}
	if t.Cflag&unix.CBAUD == bits {
		return nil
	}
	t.Cflag = t.Cflag&^unix.CBAUD | bits
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, t); err != nil {
		return fmt.Errorf("serial port: %w", err)
	}
	return nil
}
