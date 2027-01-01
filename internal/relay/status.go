package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// States of a connection.
const (
	Unresolved = "unresolved" // its name is not known in DNS
	Connecting = "connecting"
	Waiting    = "waiting"  // for the next attempt
	Starting   = "starting" // connected, and the reports are about to begin
	Connected  = "connected"
)

// Status is what is known about a station.
type Status struct {
	Name         string   `json:"name"`
	Host         string   `json:"host"` // as configured, a name or an address
	Address      string   `json:"address,omitempty"`
	Port         uint16   `json:"port"`
	Instance     string   `json:"instance,omitempty"`
	LocalAddress string   `json:"local_address,omitempty"` // as configured
	Monitor      []string `json:"monitor"`
	BufferLimit  uint64   `json:"buffer_limit"` // bytes

	State string    `json:"state"`
	Since time.Time `json:"since"`
	// Local and Remote are the ends of the connection.
	Local  string `json:"local,omitempty"`
	Remote string `json:"remote,omitempty"`
	// Sent is what the station has confirmed on this connection, in bytes.
	Sent     uint64     `json:"sent"`
	LastSent *time.Time `json:"last_sent,omitempty"`
	// Queued waits for the station, in bytes, without the little that is on its way through
	// this router.
	Queued uint64 `json:"queued"`

	// Connections counts them since the router or this station started.
	Connections uint64 `json:"connections"`
	// Failed counts the attempts since the last connection.
	Failed      uint64     `json:"failed_attempts"`
	NextAttempt *time.Time `json:"next_attempt,omitempty"`
	// LastError is why the last connection ended or could not be made.
	LastError   string     `json:"last_error,omitempty"`
	LastErrorAt *time.Time `json:"last_error_at,omitempty"`
}

// link is the state of the connection to a station.
type link struct {
	stop func() // and waits for the end

	mu          sync.Mutex
	target      Target
	again       context.CancelCauseFunc // ends the connection or the pause
	state       string
	since       time.Time
	conn        *net.TCPConn
	connections uint64
	failed      uint64
	next        time.Time
	last        error
	lastAt      time.Time
}

func (l *link) set(f func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f()
}

func (l *link) change(state string) {
	l.set(func() { l.state, l.since = state, time.Now() })
}

// ended remembers why there is no connection, and when the next attempt follows.
func (l *link) ended(err error, next time.Time) {
	l.set(func() {
		now, cleared := time.Now(), errors.Is(err, errCleared)
		if l.conn == nil && !cleared {
			l.failed++
		}
		if l.conn != nil || !cleared { // an attempt that was cut short says nothing new
			l.last, l.lastAt = err, now
		}
		l.conn, l.state, l.since, l.next = nil, Waiting, now, next
	})
}

func (l *link) status() Status {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.target
	s := Status{Name: t.Name, Host: t.Host, Port: t.Address.Port(), Instance: t.Instance, Monitor: t.Monitor, BufferLimit: uint64(t.BufferLimit) << 20,
		State: l.state, Since: l.since, Connections: l.connections, Failed: l.failed}
	if t.Address.IsValid() {
		s.Address = t.Address.Addr().String()
	}
	if t.Local.IsValid() {
		s.LocalAddress = t.Local.String()
	}
	if l.last != nil {
		at := l.lastAt
		s.LastError, s.LastErrorAt = l.last.Error(), &at
	}
	if l.state == Waiting {
		next := l.next
		s.NextAttempt = &next
	}
	if l.conn != nil {
		s.Local, s.Remote = l.conn.LocalAddr().String(), l.conn.RemoteAddr().String()
		var last time.Time
		if s.Sent, s.Queued, last = transfer(l.conn); s.Sent > 0 {
			s.LastSent = &last
		}
	}
	return s
}

// transfer asks the kernel what the other side has confirmed, what is on the way to it, and
// when something was sent. So nothing has to be counted while it is copied.
func transfer(c *net.TCPConn) (sent, queued uint64, last time.Time) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, 0, last
	}
	_ = raw.Control(func(fd uintptr) {
		if i, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			// The kernel counts the start of a connection as a byte.
			sent, last = max(i.Bytes_acked, 1)-1, time.Now().Add(-time.Duration(i.Last_data_sent)*time.Millisecond)
		}
		if n, err := unix.IoctlGetInt(int(fd), unix.SIOCOUTQ); err == nil && n > 0 {
			queued = uint64(n)
		}
	})
	return sent, queued, last
}

// plain says in a few words why a connection failed. Addresses are known without it.
func plain(err error) error {
	if errors.Is(err, errSessions) {
		return err // not an error of the station
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return errMiddle
	}
	var timeout net.Error
	for _, x := range []struct {
		errno syscall.Errno
		text  string
	}{
		{unix.ECONNREFUSED, "connection refused"},
		{unix.ECONNRESET, "reset by the station"},
		{unix.EPIPE, errStation.Error()},
		{unix.ETIMEDOUT, "no answer"},
		{unix.EHOSTUNREACH, "the station cannot be reached"},
		{unix.ENETUNREACH, "no route to the station"},
		{unix.EADDRNOTAVAIL, "this router has no address to connect from"},
		{unix.ENODEV, "the routing instance does not exist"},
	} {
		if errors.Is(err, x.errno) {
			return errors.New(x.text)
		}
	}
	if errors.As(err, &timeout) && timeout.Timeout() {
		return errors.New("no answer")
	}
	return err
}
