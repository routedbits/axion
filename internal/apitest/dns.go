package apitest

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/routedbits/axion/internal/supervise"
)

// resolver knows the names in m.Names, each with a dot at the end. Without any there
// is no name server.
func (m *Machine) resolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		if m.Names == nil {
			return nil, errors.New("no DNS here")
		}
		ours, theirs := net.Pipe()
		supervise.Go("test", func() {
			defer func() { _ = ours.Close() }()
			for m.answer(ours) == nil {
			}
		})
		return theirs, nil
	}}
}

// answer handles one question, as over TCP.
func (m *Machine) answer(c net.Conn) error {
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return err
	}
	b := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	var q dnsmessage.Message
	if err := q.Unpack(b); err != nil {
		return err
	}
	name := q.Questions[0].Name
	out := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true}, Questions: q.Questions}
	l, known := m.Names[name.String()]
	if !known {
		out.RCode = dnsmessage.RCodeNameError
	}
	for _, s := range l {
		if s == "no answer for inet6" {
			if q.Questions[0].Type == dnsmessage.TypeAAAA {
				out.RCode = dnsmessage.RCodeServerFailure
			}
			continue
		}
		a := netip.MustParseAddr(s)
		h := dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET}
		switch t := q.Questions[0].Type; {
		case t == dnsmessage.TypeA && a.Is4():
			out.Answers = append(out.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: a.As4()}})
		case t == dnsmessage.TypeAAAA && a.Is6():
			out.Answers = append(out.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
		}
	}
	b, err := out.Pack()
	if err != nil {
		return err
	}
	_, err = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
	return err
}
