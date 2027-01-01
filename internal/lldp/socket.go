package lldp

import (
	"fmt"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// socket receives the LLDP frames of all interfaces that it has joined.
type socket struct {
	file *os.File
	raw  syscall.RawConn
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func open() (*socket, error) {
	// The kernel only delivers this type of frames, and writes their headers.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, int(htons(ethertype)))
	if err != nil {
		return nil, fmt.Errorf("open a socket: %w", err)
	}
	// Nobody has much to say, so whoever does fills no memory.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 64<<10)
	s := &socket{file: os.NewFile(uintptr(fd), "lldp")}
	if s.raw, err = s.file.SyscallConn(); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *socket) close() { _ = s.file.Close() }

// wake ends a read.
func (s *socket) wake() { _ = s.file.SetReadDeadline(time.Unix(1, 0)) }

// read returns the length of a frame and the interface that it came from, which is 0 if it
// was not sent to a group. It ends at once if there is something else to do.
func (s *socket) read(b []byte, until time.Time, busy func() bool) (n, index int, err error) {
	if err := s.file.SetReadDeadline(until); err != nil {
		return 0, 0, err
	}
	if busy() { // since before the line above, which has undone the wake
		return 0, 0, os.ErrDeadlineExceeded
	}
	var failure error
	err = s.raw.Read(func(fd uintptr) bool {
		for {
			var from unix.Sockaddr
			n, from, failure = unix.Recvfrom(int(fd), b, 0)
			switch failure {
			case unix.EAGAIN:
				return false
			case unix.EINTR, unix.ENETDOWN: // an interface went down
				continue
			}
			if l, ok := from.(*unix.SockaddrLinklayer); ok && l.Pkttype == unix.PACKET_MULTICAST {
				index = l.Ifindex
			}
			return true
		}
	})
	if err != nil {
		return 0, 0, err
	}
	return n, index, failure
}

func (s *socket) send(index int, b []byte) error {
	to := &unix.SockaddrLinklayer{Protocol: htons(ethertype), Ifindex: index, Halen: 6}
	copy(to.Addr[:], group)
	var failure error
	err := s.raw.Control(func(fd uintptr) { failure = unix.Sendto(int(fd), b, unix.MSG_DONTWAIT, to) })
	if err != nil {
		return err
	}
	return failure
}

func (s *socket) join(index int) error { return s.membership(unix.PACKET_ADD_MEMBERSHIP, index) }
func (s *socket) leave(index int)      { _ = s.membership(unix.PACKET_DROP_MEMBERSHIP, index) }
func (s *socket) membership(op, index int) error {
	m := unix.PacketMreq{Ifindex: int32(index), Type: unix.PACKET_MR_MULTICAST, Alen: 6}
	copy(m.Address[:], group)
	var failure error
	err := s.raw.Control(func(fd uintptr) { failure = unix.SetsockoptPacketMreq(int(fd), unix.SOL_PACKET, op, &m) })
	if err != nil {
		return err
	}
	return failure
}
