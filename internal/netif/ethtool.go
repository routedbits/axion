package netif

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// linkSettings is struct ethtool_link_settings of the kernel with room for the
// three link mode masks that follow it: supported, advertised, and advertised
// by the other end.
type linkSettings struct {
	cmd     uint32
	speed   uint32
	duplex  uint8
	port    uint8
	phy     uint8
	autoneg uint8
	mdio    uint8
	mdix    uint8
	mdixCfg uint8
	words   int8 // length of each mask
	_       [4]uint8
	_       [7]uint32
	masks   [3 * 127]uint32
}

const (
	speedUnknown = 1<<32 - 1
	duplexHalf   = 0
	duplexFull   = 1
	autonegBit   = 1 << 6 // ETHTOOL_LINK_MODE_Autoneg_BIT
)

// ErrLinkMode is returned for cards without adjustable speed.
var ErrLinkMode = errors.New("the network card does not support this speed and duplex")

func ethtool(name string, s *linkSettings) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var req struct {
		name [unix.IFNAMSIZ]byte
		data unsafe.Pointer
		_    [16]byte
	}
	copy(req.name[:unix.IFNAMSIZ-1], name)
	req.data = unsafe.Pointer(s)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&req)))
	runtime.KeepAlive(s)
	if errno != 0 {
		return errno
	}
	return nil
}

func getLinkSettings(name string) (*linkSettings, error) {
	// The first request only asks for the length of the masks, which the
	// kernel returns as a negative number.
	s := &linkSettings{cmd: unix.ETHTOOL_GLINKSETTINGS}
	if err := ethtool(name, s); err != nil {
		return nil, err
	}
	s = &linkSettings{cmd: unix.ETHTOOL_GLINKSETTINGS, words: -s.words}
	if err := ethtool(name, s); err != nil {
		return nil, err
	}
	if s.words <= 0 {
		return nil, errors.New("unexpected answer from the kernel")
	}
	return s, nil
}

func (s *linkSettings) mode() LinkMode {
	m := LinkMode{Autoneg: s.autoneg != 0}
	if s.speed != speedUnknown {
		m.Speed = int(s.speed)
	}
	switch s.duplex {
	case duplexHalf:
		m.Duplex = "half"
	case duplexFull:
		m.Duplex = "full"
	}
	return m
}

// want changes the settings to a link mode.
func (s *linkSettings) want(m LinkMode) error {
	if m.Autoneg {
		if s.masks[0]&autonegBit == 0 {
			return ErrLinkMode
		}
		s.autoneg = 1
		copy(s.masks[s.words:2*int(s.words)], s.masks[:s.words]) // offer everything
		return nil
	}
	s.autoneg, s.speed, s.duplex = 0, uint32(m.Speed), duplexFull
	if m.Duplex == "half" {
		s.duplex = duplexHalf
	}
	return nil
}

func (s *linkSettings) set(name string, m LinkMode) error {
	if err := s.want(m); err != nil {
		return err
	}
	s.cmd = unix.ETHTOOL_SLINKSETTINGS
	err := ethtool(name, s)
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
		return fmt.Errorf("%w (%w)", ErrLinkMode, err)
	}
	return err
}
