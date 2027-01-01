package dns

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Records are all records of a zone with the same name and type.
type Records struct {
	Name string `json:"name"` // like in a zone: relative to it, absolute with a dot at the end, or @
	Type string `json:"type"`
}

// Values are the data of records, each as it would be in the text of a zone. Names in
// them are relative to the zone.
type Values struct {
	TTL    *uint32  `json:"ttl,omitempty"` // missing: that of the records before, or of the zone
	Values []string `json:"values,omitempty"`
}

// Change is what to do with records.
type Change string

// All changes.
const (
	SetRecords    Change = "set" // in place of those that are there
	AddRecords    Change = "add"
	DeleteRecords Change = "delete"
)

// ErrNoRecords is returned if there is nothing to delete.
var ErrNoRecords = errors.New("the zone has no such records")

const (
	maxTTL = 1<<31 - 1 // RFC 2181
	// maxEdited is how many names and types can be changed until somebody sends the whole
	// zone again. This is for emergencies.
	maxEdited = 100
)

var validType = regexp.MustCompile(`^[A-Z][A-Z0-9-]{0,15}$`)

// edit changes records in the text of a zone, and leaves everything else as it is. It
// returns which ones these are, with their full name. Whether the result is valid is
// for Check.
func edit(zone, text string, c Change, r Records, v Values) (out, edited string, err error) {
	apex, err := labels(zone+".", nil)
	if err != nil {
		return "", "", err
	}
	name := scanner{text: r.Name, line: 1}
	word, err := name.word()
	if err != nil || word == "" || !name.end() {
		return "", "", ContentError{What: fmt.Sprintf("%q is not a name", r.Name)}
	}
	owner, err := labels(word, apex)
	if err != nil {
		return "", "", ContentError{What: err.Error()}
	}
	if !inside(owner, apex) {
		return "", "", ContentError{What: fmt.Sprintf("%s is not in the zone %s", r.Name, zone)}
	}
	kind := strings.ToUpper(r.Type)
	if !validType.MatchString(kind) || kind == "IN" {
		return "", "", ContentError{What: fmt.Sprintf("%q is not a type of records", r.Type)}
	}
	kind = cmp.Or(numbered[kind], kind)
	if signing[kind] {
		return "", "", ContentError{What: kind + " is not possible here, the router makes these records itself"}
	}
	var data []string
	switch c {
	case SetRecords, AddRecords:
		if data, err = v.lines(); err != nil {
			return "", "", err
		}
	case DeleteRecords:
		// Nobody should believe that only records with these values go.
		if v.TTL != nil || len(v.Values) > 0 {
			return "", "", ContentError{What: "all records with this name and type are deleted, whatever their values"}
		}
	default:
		return "", "", ContentError{What: fmt.Sprintf("%q is not a change, only set, add and delete", c)}
	}

	var b strings.Builder
	done, found, ttl := 0, false, ""
	orphans := false // the record that had the name for those that follow is gone
	origin, err := walk(zone, text, func(e entry) error {
		if e.kind == kind && slices.Equal(e.owner, owner) {
			if !found {
				found, ttl = true, cmp.Or(ownTTL(e.words), ownTTL(strings.Fields(e.ttl)))
			}
			if c != AddRecords {
				b.WriteString(text[done:e.start])
				done = e.end
				orphans = orphans || !e.blank
				return nil
			}
		}
		if orphans && e.blank {
			b.WriteString(text[done:e.start] + absolute(e.owner))
			done = e.start
		}
		orphans = false
		return nil
	})
	if err != nil {
		return "", "", err
	}
	if c == DeleteRecords && !found {
		return "", "", ErrNoRecords
	}
	b.WriteString(text[done:])
	if len(data) > 0 {
		if s := b.String(); s != "" && !strings.HasSuffix(s, "\n") {
			b.WriteString("\n")
		}
		if !slices.Equal(origin, apex) {
			b.WriteString("$ORIGIN " + absolute(apex) + "\n")
		}
		if v.TTL != nil {
			ttl = strconv.FormatUint(uint64(*v.TTL), 10)
		}
		for _, d := range data {
			b.WriteString(strings.Join(slices.DeleteFunc([]string{absolute(owner), ttl, kind, d}, func(s string) bool { return s == "" }), " ") + "\n")
		}
	}
	return b.String(), absolute(owner) + " " + kind, nil
}

// lines returns each value as one line that has nothing but this value.
func (v Values) lines() (out []string, err error) {
	if v.TTL != nil && *v.TTL > maxTTL {
		return nil, ContentError{What: fmt.Sprintf("the TTL is larger than %d", maxTTL)}
	}
	if len(v.Values) == 0 {
		return nil, ContentError{What: "there is no value"}
	}
	for _, x := range v.Values {
		s := scanner{text: x, line: 1}
		words, err := s.entry()
		if err != nil {
			var e ContentError
			if errors.As(err, &e) {
				err = ContentError{What: e.What}
			}
			return nil, err
		}
		if len(words) == 0 || !s.end() {
			return nil, ContentError{What: fmt.Sprintf("%q is not one value", x)}
		}
		out = append(out, strings.Join(words, " ")) // without comments and parentheses
	}
	return out, nil
}

// ownTTL returns the TTL that a record has itself.
func ownTTL(words []string) string {
	for _, w := range words {
		if w[0] >= '0' && w[0] <= '9' {
			return w
		}
		if !strings.EqualFold(w, "IN") {
			break
		}
	}
	return ""
}

// absolute is the opposite of labels.
func absolute(name []string) string {
	var b strings.Builder
	for _, l := range name {
		for _, c := range []byte(l) {
			if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-_*/", c) >= 0 {
				b.WriteByte(c)
			} else {
				fmt.Fprintf(&b, "\\%03d", c)
			}
		}
		b.WriteByte('.')
	}
	return b.String()
}

// Edit changes records in the newest contents, for an emergency. It is the same as to send
// the changed text, but the version remembers what was changed since the contents were sent
// as a whole.
func (m *Manager) Edit(ctx context.Context, z Stored, user string, c Change, r Records, v Values) (Version, bool, error) {
	m.editing.Lock()
	defer m.editing.Unlock()
	if !m.configured(z) {
		return Version{}, false, ErrUnknown
	}
	if files, good := m.store().newest(z); files && !good {
		return Version{}, false, errOnlyEarlier
	}
	old, text, err := m.store().read(z, 0)
	if err != nil {
		return Version{}, false, err
	}
	next, edited, err := edit(z.Zone, text, c, r, v)
	if err != nil {
		return Version{}, false, err
	}
	all := slices.Clone(old.Edited)
	if !slices.Contains(all, edited) {
		if all = append(all, edited); len(all) > maxEdited {
			return Version{}, false, ContentError{What: fmt.Sprintf("more than %d changes since the zone was sent as a whole", maxEdited)}
		}
		slices.Sort(all)
	}
	out, changed, err := m.put(ctx, z, user, next, all)
	// Nobody has seen the lines of this text.
	return out, changed, withoutLines(err)
}

// withoutLines removes the numbers of lines from what Check returns.
func withoutLines(err error) error {
	if err == nil {
		return nil
	}
	l := []error{err}
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		l = j.Unwrap()
	}
	var out []error
	for _, e := range l {
		var c ContentError
		if errors.As(e, &c) {
			e = ContentError{What: c.What}
		}
		out = append(out, e)
	}
	return errors.Join(out...)
}
