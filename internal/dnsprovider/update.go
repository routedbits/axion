package dnsprovider

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	updateOpCode  = 5
	typeDNAME     = dnsmessage.Type(39)
	classNone     = dnsmessage.Class(254)
	exchangeTime  = 15 * time.Second
	codeNoName    = dnsmessage.RCodeNameError
	codeExists    = dnsmessage.RCode(7) // a set of records that should not be there
	codeMissing   = dnsmessage.RCode(8)
	codeForeign   = dnsmessage.RCode(9)
	codeOtherZone = dnsmessage.RCode(10)
)

// Server is a DNS server that accepts updates (RFC 2136) with a key (RFC 8945).
type Server struct {
	Host      string // name or address
	Port      int
	Key       string // its name
	Algorithm string // one of Algorithms
	Secret    string // in base64
}

// Updates changes records on a DNS server.
//
// Records in DNS have no comments. So the comment of an address is in a TXT record of the same
// name, followed by the address.
type Updates struct {
	Server
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
}

func (u Updates) errorf(format string, a ...any) error {
	return fmt.Errorf("DNS server "+u.Host+": "+format, a...)
}

// exchange sends a message and returns the answer, which is from the server for sure.
func (u Updates) exchange(ctx context.Context, m dnsmessage.Message) (*dnsmessage.Message, error) {
	m.ID = uint16(rand.Uint32()) //nolint:gosec // the key protects, not the ID
	packed, err := m.Pack()
	if err != nil {
		return nil, u.errorf("%w", err)
	}
	s, err := newSigner(u.Server)
	if err != nil {
		return nil, u.errorf("%w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, exchangeTime)
	defer cancel()
	// Always TCP: answers of any size, and nobody else can make the server send them to others.
	c, err := u.Dial(ctx, "tcp", net.JoinHostPort(u.Host, strconv.Itoa(u.Port)))
	if err != nil {
		return nil, u.errorf("%w", err)
	}
	defer func() { _ = c.Close() }()
	defer context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })()
	signed := s.sign(packed, time.Now())
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(signed))), signed...)); err != nil {
		return nil, u.errorf("%w", err)
	}
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, u.errorf("no answer: %w", err)
	}
	b := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, b); err != nil {
		return nil, u.errorf("no answer: %w", err)
	}
	if b, err = s.verify(b, time.Now()); err != nil {
		return nil, u.errorf("%w", err)
	}
	var out dnsmessage.Message
	if err := out.Unpack(b); err != nil {
		return nil, u.errorf("unreadable answer: %w", err)
	}
	if out.ID != m.ID || !out.Response || out.OpCode != m.OpCode {
		return nil, u.errorf("the answer is for something else")
	}
	return &out, nil
}

func (u Updates) ask(ctx context.Context, name string, t dnsmessage.Type) (*dnsmessage.Message, error) {
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, u.errorf("%s: %w", name, err)
	}
	return u.exchange(ctx, dnsmessage.Message{Questions: []dnsmessage.Question{{Name: n, Type: t, Class: dnsmessage.ClassINET}}})
}

func sameName(n dnsmessage.Name, s string) bool {
	return strings.EqualFold(strings.TrimSuffix(n.String(), "."), s)
}

// Zone finds the zone that a name is in, by asking the server.
func (u Updates) Zone(ctx context.Context, name string) (Zone, error) {
	for n := name; n != ""; _, n, _ = strings.Cut(n, ".") {
		m, err := u.ask(ctx, n, dnsmessage.TypeSOA)
		if err != nil {
			return Zone{}, err
		}
		has := func(l []dnsmessage.Resource, types ...dnsmessage.Type) bool {
			return slices.ContainsFunc(l, func(r dnsmessage.Resource) bool { return slices.Contains(types, r.Header.Type) })
		}
		switch {
		case !m.Authoritative && m.RCode == dnsmessage.RCodeSuccess && has(m.Authorities, dnsmessage.TypeNS):
			return Zone{}, u.errorf("says that other servers are responsible for %s", n)
		case !m.Authoritative || has(m.Answers, dnsmessage.TypeCNAME, typeDNAME):
			continue // the zone may be that of another name then
		}
		for _, r := range slices.Concat(m.Answers, m.Authorities) {
			zone := strings.ToLower(strings.TrimSuffix(r.Header.Name.String(), "."))
			if r.Header.Type != dnsmessage.TypeSOA || zone != n && !strings.HasSuffix(n, "."+zone) {
				continue
			}
			z := Zone{ID: zone}
			if m, err = u.ask(ctx, zone, dnsmessage.TypeNS); err != nil {
				return Zone{}, err
			}
			for _, r := range m.Answers {
				if ns, ok := r.Body.(*dnsmessage.NSResource); ok && sameName(r.Header.Name, zone) {
					z.NameServers = append(z.NameServers, strings.TrimSuffix(ns.NS.String(), "."))
				}
			}
			return z, nil
		}
	}
	return Zone{}, u.errorf("serves no zone for %s", name)
}

// lookup returns the records of one type. They may come from a name with *.
func (u Updates) lookup(ctx context.Context, name string, t dnsmessage.Type) ([]dnsmessage.Resource, error) {
	m, err := u.ask(ctx, name, t)
	if err != nil {
		return nil, err
	}
	if m.RCode != dnsmessage.RCodeSuccess && m.RCode != codeNoName || !m.Authoritative {
		return nil, u.errorf("does not serve %s: %s", name, m.RCode)
	}
	return slices.DeleteFunc(m.Answers, func(r dnsmessage.Resource) bool { return r.Header.Type != t || !sameName(r.Header.Name, name) }), nil
}

// real tells whether a name has records of a type itself, and not through a name with *.
func (u Updates) real(ctx context.Context, z Zone, n dnsmessage.Name, t dnsmessage.Type) (bool, error) {
	code, err := u.change(ctx, z, []dnsmessage.Resource{missing(n, t)}, nil)
	if err == nil && code != dnsmessage.RCodeSuccess && code != codeExists {
		err = u.refusal(z, n.String(), code)
	}
	return code == codeExists, err
}

// List returns the addresses of a name. Their ID is what they say.
func (u Updates) List(ctx context.Context, z Zone, name string) (out []Record, err error) {
	texts, err := u.lookup(ctx, name, dnsmessage.TypeTXT)
	if err != nil {
		return nil, err
	}
	for _, t := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		l, err := u.lookup(ctx, name, t)
		if err != nil {
			return nil, err
		}
		ours := false
		var found []Record
		for _, r := range l {
			rec := Record{Type: typeName(t), Name: name, Content: content(r), TTL: int(r.Header.TTL)}
			rec.ID = id(rec)
			for _, x := range texts {
				if n, ok := noteOf(x); ok && n.Type == rec.Type && n.Content == rec.Content {
					rec.Comment, ours = n.Comment, true
				}
			}
			found = append(found, rec)
		}
		if len(found) > 0 && !ours {
			if ours, err = u.real(ctx, z, l[0].Header.Name, t); err != nil {
				return nil, err
			}
		}
		if ours {
			out = append(out, found...)
		}
	}
	return out, nil
}

func id(r Record) string { return r.Type + " " + r.Name + " " + r.Content }

func typeName(t dnsmessage.Type) string { return strings.TrimPrefix(t.String(), "Type") }

// content returns the address in a record, if any.
func content(r dnsmessage.Resource) string {
	switch b := r.Body.(type) {
	case *dnsmessage.AResource:
		return netip.AddrFrom4(b.A).String()
	case *dnsmessage.AAAAResource:
		return netip.AddrFrom16(b.AAAA).String()
	}
	return ""
}

// noteFor is the text that says whose an address is, such as "axion edge1 A 192.0.2.1". With
// the address, it does not count for what somebody else puts in its place.
func noteFor(r Record) string { return r.Comment + " " + r.Type + " " + r.Content }

// noteOf reads what noteFor has written.
func noteOf(r dnsmessage.Resource) (out Record, ok bool) {
	txt, ok := r.Body.(*dnsmessage.TXTResource)
	if !ok {
		return out, false
	}
	s := strings.Join(txt.TXT, "")
	f := strings.Split(s, " ")
	if len(f) != 4 || f[0] != "axion" {
		return out, false
	}
	out = Record{Comment: f[0] + " " + f[1], Type: f[2], Content: f[3]}
	return out, true
}

// resource returns what a record is in DNS.
func resource(r Record) (out dnsmessage.Resource, err error) {
	n, err := dnsmessage.NewName(r.Name + ".")
	if err != nil {
		return out, err
	}
	out.Header = dnsmessage.ResourceHeader{Name: n, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: uint32(r.TTL)}
	a, err := netip.ParseAddr(r.Content)
	switch {
	case r.Type == "TXT":
		out.Body, err = &dnsmessage.TXTResource{TXT: []string{strings.Trim(r.Content, `"`)}}, nil
	case err != nil:
	case r.Type == "A" && a.Is4():
		out.Header.Type, out.Body = dnsmessage.TypeA, &dnsmessage.AResource{A: a.As4()}
	case r.Type == "AAAA" && a.Is6():
		out.Header.Type, out.Body = dnsmessage.TypeAAAA, &dnsmessage.AAAAResource{AAAA: a.As16()}
	default:
		err = fmt.Errorf("%s is no content for a record of type %s", r.Content, r.Type)
	}
	return out, err
}

// missing demands that a name has no records of a type.
func missing(n dnsmessage.Name, t dnsmessage.Type) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: n, Class: classNone}, Body: &dnsmessage.UnknownResource{Type: t}}
}

// gone removes exactly one record.
func gone(r dnsmessage.Resource) dnsmessage.Resource {
	r.Header.Class, r.Header.TTL = classNone, 0
	return r
}

// change updates a zone, all or nothing, if what it demands is true.
func (u Updates) change(ctx context.Context, z Zone, demands, updates []dnsmessage.Resource) (dnsmessage.RCode, error) {
	zone, err := dnsmessage.NewName(z.ID + ".")
	if err != nil {
		return 0, u.errorf("%w", err)
	}
	m, err := u.exchange(ctx, dnsmessage.Message{Header: dnsmessage.Header{OpCode: updateOpCode},
		Questions: []dnsmessage.Question{{Name: zone, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET}},
		Answers:   demands, Authorities: updates})
	if err != nil {
		return 0, err
	}
	return m.RCode, nil
}

func (u Updates) refusal(z Zone, name string, code dnsmessage.RCode) error {
	why := code.String()
	switch code {
	case dnsmessage.RCodeRefused:
		why = "the key " + u.Key + " is not allowed to change it"
	case dnsmessage.RCodeNotImplemented:
		why = "the server does not accept updates"
	case codeExists:
		why = "there are other records of this name, such as a CNAME"
	case codeMissing:
		why = "somebody else has just changed it"
	case codeForeign, codeOtherZone:
		why = "the server is not responsible for it"
	}
	return u.errorf("cannot change %s in the zone %s: %s", name, z.ID, why)
}

// Create adds a record.
func (u Updates) Create(ctx context.Context, z Zone, r Record) (string, error) {
	return id(r), u.put(ctx, z, r)
}

// Update replaces a record.
func (u Updates) Update(ctx context.Context, z Zone, r Record) error { return u.put(ctx, z, r) }

// put writes a record in place of the one that its ID names, if any.
func (u Updates) put(ctx context.Context, z Zone, r Record) error {
	want, err := resource(r)
	if err != nil {
		return u.errorf("%w", err)
	}
	// A server ignores addresses for a name with a CNAME, and does not say so.
	noAlias := missing(want.Header.Name, dnsmessage.TypeCNAME)
	demands := []dnsmessage.Resource{noAlias}
	var updates []dnsmessage.Resource
	var old dnsmessage.Resource
	switch {
	case r.ID != "":
		if old, err = fromID(r.ID); err != nil {
			return u.errorf("%w", err)
		}
		now, err := u.lookup(ctx, r.Name, old.Header.Type)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(now, func(x dnsmessage.Resource) bool { return content(x) == content(old) })
		if i < 0 {
			return u.refusal(z, r.Name, codeMissing)
		}
		for _, x := range now { // all of them must still be there
			x.Header.TTL = 0
			demands = append(demands, x)
		}
		old = now[i]
		updates = append(updates, gone(old))
	case r.Type != "TXT":
		demands = append(demands, missing(want.Header.Name, want.Header.Type)) // somebody may have been faster
	}
	if r.Comment != "" {
		texts, err := u.lookup(ctx, r.Name, dnsmessage.TypeTXT)
		if err != nil {
			return err
		}
		note := dnsmessage.Resource{Header: want.Header, Body: &dnsmessage.TXTResource{TXT: []string{noteFor(r)}}}
		for _, x := range texts {
			note.Header.TTL = x.Header.TTL // all texts of a name have the same one
			if n, ok := noteOf(x); ok && n.Type == r.Type && (n.Content == content(old) || n.Content == r.Content || n.Comment == r.Comment) && noteFor(n) != noteFor(r) {
				updates = append(updates, gone(x))
			}
		}
		updates = append(updates, note)
	}
	if err := u.must(ctx, z, r.Name, demands, append(updates, want)); err != nil {
		return err
	}
	if r.ID != "" && content(old) == content(want) && old.Header.TTL != want.Header.TTL {
		return u.retime(ctx, z, r.Name, old, want)
	}
	return nil
}

// retime changes the TTL of a record on servers that keep the old one if the record goes and
// comes at once. The name has no address in between, so this is only for them.
func (u Updates) retime(ctx context.Context, z Zone, name string, old, want dnsmessage.Resource) error {
	now, err := u.lookup(ctx, name, want.Header.Type)
	if err != nil {
		return err
	}
	var all, others []dnsmessage.Resource // that must be there, before and in between
	kept := false
	for _, x := range now {
		same := content(x) == content(want)
		kept = kept || same && x.Header.TTL == old.Header.TTL
		x.Header.TTL = 0
		all = append(all, x)
		if !same {
			others = append(others, x)
		}
	}
	if !kept {
		return nil
	}
	if len(others) == 0 {
		others = append(others, missing(want.Header.Name, want.Header.Type))
	}
	err = u.must(ctx, z, name, all, []dnsmessage.Resource{gone(want)})
	if err == nil {
		err = u.must(ctx, z, name, others, []dnsmessage.Resource{want})
	}
	if err != nil {
		// Back to the old one, also if there was no time left. The server refuses it if the
		// record never went, and if this fails too, the next attempt makes a new one.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), exchangeTime)
		defer cancel()
		_ = u.must(ctx, z, name, others, []dnsmessage.Resource{old})
	}
	return err
}

// must is change for which everything but success is an error.
func (u Updates) must(ctx context.Context, z Zone, name string, demands, updates []dnsmessage.Resource) error {
	code, err := u.change(ctx, z, demands, updates)
	if err == nil && code != dnsmessage.RCodeSuccess {
		err = u.refusal(z, name, code)
	}
	return err
}

func fromID(id string) (dnsmessage.Resource, error) {
	f := strings.SplitN(id, " ", 3)
	if len(f) < 3 {
		return dnsmessage.Resource{}, errors.New("no such record")
	}
	return resource(Record{Type: f[0], Name: f[1], Content: f[2]})
}

// Delete removes a record, and what says whose it is.
func (u Updates) Delete(ctx context.Context, z Zone, id string) error {
	old, err := fromID(id)
	if err != nil {
		return u.errorf("%w", err)
	}
	name := strings.TrimSuffix(old.Header.Name.String(), ".")
	updates := []dnsmessage.Resource{gone(old)}
	if old.Header.Type != dnsmessage.TypeTXT {
		texts, err := u.lookup(ctx, name, dnsmessage.TypeTXT)
		if err != nil {
			return err
		}
		for _, x := range texts {
			if n, ok := noteOf(x); ok && n.Type == typeName(old.Header.Type) && n.Content == content(old) {
				updates = append(updates, gone(x))
			}
		}
	}
	return u.must(ctx, z, name, nil, updates)
}
