package platform

import (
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
func (m *Root) SetSerialSpeed(baud int) error {
	remembered := ""
	switch {
	case m.Stop != nil && baud != 0:
		return ErrContainer
	case m.Stop != nil:
		return nil
	case baud == 0 && m.Recovery:
		return nil // whoever recovers the router sees the boot menu at this speed
	case baud == 0:
		baud = image.DefaultBaud
	default:
		remembered = strconv.Itoa(baud)
	}
	bits, ok := baudBits[baud]
	if !ok {
		return fmt.Errorf("no speed of a serial port: %d", baud)
	}
	return errors.Join(m.setBaud(bits), m.SlotSet.SetSerial(remembered))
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
