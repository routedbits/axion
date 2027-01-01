package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	queryTimeout = time.Second
	typeRRSIG    = dnsmessage.Type(46)
)

// errGone means that nothing listens any more.
var errGone = errors.New("the server does not run")

// ask gets the SOA record of a zone from a server and returns until when its signature
// is valid. The server signs everything at the same time, so that is true for the rest.
// It has a socket for that, so neither routes nor a firewall matter.
func ask(socket, zone string, signed bool) (until time.Time, err error) {
	name, err := dnsmessage.NewName(zone + ".")
	if err != nil {
		return until, err
	}
	id := uint16(rand.Uint32()) //nolint:gosec // nobody else is on this socket
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id})
	var opt dnsmessage.ResourceHeader
	err = errors.Join(
		b.StartQuestions(), b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET}),
		b.StartAdditionals(), opt.SetEDNS0(4096, dnsmessage.RCodeSuccess, true), b.OPTResource(opt, dnsmessage.OPTResource{}))
	if err != nil {
		return until, err
	}
	q, err := b.Finish()
	if err != nil {
		return until, err
	}
	a, err := exchange(socket, q)
	if err != nil {
		return until, err
	}
	return read(a, id, signed)
}

// exchange sends a message as over TCP.
func exchange(socket string, q []byte) ([]byte, error) {
	c, err := net.DialTimeout("unix", socket, queryTimeout)
	if err != nil {
		return nil, errGone
	}
	defer func() { _ = c.Close() }()
	if err := c.SetDeadline(time.Now().Add(queryTimeout)); err != nil {
		return nil, err
	}
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		return nil, errors.New("the server does not take questions")
	}
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, errors.New("the server does not answer")
	}
	a := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, a); err != nil {
		return nil, errors.New("the server does not answer")
	}
	return a, nil
}

func read(a []byte, id uint16, signed bool) (until time.Time, err error) {
	var p dnsmessage.Parser
	h, err := p.Start(a)
	if err != nil {
		return until, err
	}
	if h.ID != id || !h.Response {
		return until, errors.New("the server sent something else than an answer")
	}
	if h.RCode != dnsmessage.RCodeSuccess || !h.Authoritative {
		return until, fmt.Errorf("the server refuses the zone: %s", h.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		return until, err
	}
	soa := false
	for {
		r, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return until, err
		}
		if r.Type != typeRRSIG {
			soa = soa || r.Type == dnsmessage.TypeSOA
			if err := p.SkipAnswer(); err != nil {
				return until, err
			}
			continue
		}
		u, err := p.UnknownResource()
		if err != nil {
			return until, err
		}
		if len(u.Data) < 12 {
			return until, errors.New("a signature is damaged")
		}
		if t := time.Unix(int64(binary.BigEndian.Uint32(u.Data[8:])), 0); until.IsZero() || t.Before(until) {
			until = t
		}
	}
	switch {
	case !soa:
		return until, errors.New("the server answers without a SOA record")
	case signed && until.IsZero():
		return until, errors.New("the server answers without a signature")
	case signed && until.Before(time.Now()):
		return until, errors.New("the signatures have expired")
	}
	return until, nil
}
