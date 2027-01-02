package telemetry

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"time"

	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/vrf"
)

// Transports of syslog.
const (
	UDP = "udp"
	TCP = "tcp"
	TLS = "tls"
)

const sendTimeout = 15 * time.Second

// Syslog sends messages in the format of RFC 5424.
type Syslog struct {
	Name, Hostname string
	Address        string // host:port
	Transport      string
	Instance       string       // routing instance, "" for the default one
	Secure         outbound.TLS // with Transport TLS
	Selection
}

type syslogConn struct {
	Syslog
	conn net.Conn
	// current tells whether the router would still trust the other end.
	current func() bool
}

func (s *syslogConn) close() {
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
}

func (s *syslogConn) dial(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	if s.Transport == TLS {
		conn, current, err := outbound.DialTLS(ctx, vrf.Device(s.Instance), s.Address, s.Secure)
		s.current = current
		return conn, err
	}
	return outbound.DialerIn(vrf.Device(s.Instance)).DialContext(ctx, s.Transport, s.Address)
}

func (s *syslogConn) send(ctx context.Context, entries []logs.Entry) (err error) {
	if s.conn != nil && (s.Transport != UDP && s.dead() || s.Transport == TLS && !s.current()) {
		s.close()
	}
	if s.conn == nil {
		if s.conn, err = s.dial(ctx); err != nil {
			s.conn = nil
			return err
		}
	}
	defer func() {
		if err != nil {
			s.close()
		}
	}()
	if err := s.conn.SetDeadline(time.Now().Add(sendTimeout)); err != nil {
		return err
	}
	var stream bytes.Buffer
	for i := range entries {
		m := s.format(&entries[i])
		if s.Transport == UDP {
			if _, err := s.conn.Write(m); err != nil {
				return err
			}
			continue
		}
		fmt.Fprintf(&stream, "%d %s", len(m), m) // octet counting, RFC 6587 and 5425
	}
	if stream.Len() > 0 {
		_, err = s.conn.Write(stream.Bytes())
	}
	return err
}

// dead tells whether the other end has closed the connection. Writing to it
// would seem to succeed once.
func (s *syslogConn) dead() bool {
	_ = s.conn.SetReadDeadline(time.Now().Add(time.Millisecond))
	_, err := s.conn.Read(make([]byte, 1))
	ne, ok := err.(net.Error) //nolint:errorlint // connections return it as it is
	return err != nil && (!ok || !ne.Timeout())
}

func (s *Syslog) format(e *logs.Entry) []byte {
	facility := 3 // daemon
	if e.Source == logs.Kernel || e.Source == logs.Firewall {
		facility = 0
	}
	return fmt.Appendf(nil, "<%d>1 %s %s %s - - - %s", facility<<3|int(e.Level),
		e.Time.UTC().Format("2006-01-02T15:04:05.000000Z"), s.Hostname, e.Source, e.Message)
}
