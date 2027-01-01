package lldp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// socket sends and receives the content of LLDP frames. The kernel writes their headers.
type socket struct {
	file *os.File
	raw  syscall.RawConn
}

// linkHeader is where the header of a frame starts for a filter (SKF_LL_OFF, -0x200000).
const linkHeader = 0xffe00000

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// newSender returns a socket that receives nothing.
func newSender() (*socket, error) {
	// It only receives once it is bound to a type of frames.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open a socket: %w", err)
	}
	s := &socket{file: os.NewFile(uintptr(fd), "lldp")}
	if s.raw, err = s.file.SyscallConn(); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// newListener returns a socket that receives what somebody on the cable has sent.
func newListener(index int) (*socket, error) {
	s, err := newSender()
	if err != nil {
		return nil, err
	}
	err = s.control(func(fd int) error {
		// The filter comes first, so that nothing gets past it.
		load := func(size uint16, at uint32) unix.SockFilter {
			return unix.SockFilter{Code: unix.BPF_LD | size | unix.BPF_ABS, K: linkHeader + at}
		}
		unless := func(v uint32, skip uint8) unix.SockFilter {
			return unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: skip, K: v}
		}
		filter := []unix.SockFilter{
			load(unix.BPF_W, 0), unless(binary.BigEndian.Uint32(group), 3),
			load(unix.BPF_H, 4), unless(uint32(binary.BigEndian.Uint16(group[4:])), 1),
			{Code: unix.BPF_RET, K: 0xffff},
			{Code: unix.BPF_RET, K: 0},
		}
		if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}); err != nil {
			return fmt.Errorf("filter frames: %w", err)
		}
		// Nobody has much to say, so whoever does fills no memory.
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 16<<10)
		// The card has to accept this address. That ends with the socket.
		m := unix.PacketMreq{Ifindex: int32(index), Type: unix.PACKET_MR_MULTICAST, Alen: 6}
		copy(m.Address[:], group)
		if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &m); err != nil {
			return fmt.Errorf("join the group: %w", err)
		}
		return unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(ethertype), Ifindex: index})
	})
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *socket) close() { _ = s.file.Close() }

func (s *socket) control(f func(fd int) error) error {
	var failure error
	if err := s.raw.Control(func(fd uintptr) { failure = f(int(fd)) }); err != nil {
		return err
	}
	return failure
}

// read returns the length of a frame, which is 0 if it has no content or is not for us. An
// os.File would take an empty one for the end.
func (s *socket) read(b []byte) (n int, err error) {
	var failure error
	err = s.raw.Read(func(fd uintptr) bool {
		for {
			var from unix.Sockaddr
			n, from, failure = unix.Recvfrom(int(fd), b, 0)
			switch failure {
			case unix.EAGAIN:
				return false
			case unix.EINTR, unix.ENETDOWN: // an interface that goes down says so once, and may come back
				continue
			case nil:
				// That of a VLAN without an interface is for somebody else.
				if l, ok := from.(*unix.SockaddrLinklayer); !ok || l.Pkttype != unix.PACKET_MULTICAST {
					n = 0
				}
			}
			return true
		}
	})
	return n, errors.Join(err, failure)
}

func (s *socket) send(index int, b []byte) error {
	to := &unix.SockaddrLinklayer{Protocol: htons(ethertype), Ifindex: index, Halen: 6}
	copy(to.Addr[:], group)
	return s.control(func(fd int) error { return unix.Sendto(fd, b, unix.MSG_DONTWAIT, to) })
}
