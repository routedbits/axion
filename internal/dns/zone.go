package dns

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ContentError says what is wrong with the contents of a zone.
type ContentError struct {
	Line int // 0 for the zone as a whole
	What string
}

func (e ContentError) Error() string {
	if e.Line == 0 {
		return e.What
	}
	return fmt.Sprintf("line %d: %s", e.Line, e.What)
}

const maxReported = 10 // errors at once

// check reads the contents of a zone like Knot does, and refuses what Knot would accept
// or ignore, but should not be there: other files, and names outside of the zone.
// Everything else is left to kzonecheck.
func check(zone, text string) (size, error) {
	if len(text) > MaxZone {
		return size{}, ContentError{What: fmt.Sprintf("the zone is larger than %d bytes", MaxZone)}
	}
	c := newCounter()
	_, err := walk(zone, text, func(e entry) error {
		if signing[e.kind] {
			return ContentError{e.line, e.kind + " is not possible here, the router makes these records itself"}
		}
		if err := c.add(e.owner, e.apex, e.origin, e.kind, e.words); err != nil {
			return ContentError{e.line, err.Error()}
		}
		return nil
	})
	if err != nil {
		return size{}, err
	}
	return c.size, nil
}

// entry is a record in the text of a zone.
type entry struct {
	start, end int // in the text, with the end of the line
	line       int
	blank      bool // it has the owner of the one before, and does not say so
	owner      []string
	apex       []string
	origin     []string // for relative names
	ttl        string   // that of $TTL, "" without one
	kind       string
	words      []string // without the owner
}

// walk calls a function for all records of a zone. It returns the origin at the end.
func walk(zone, text string, f func(entry) error) (origin []string, err error) {
	s := scanner{text: text, line: 1}
	apex, err := labels(zone+".", nil)
	if err != nil {
		return nil, ContentError{What: err.Error()}
	}
	origin = apex
	var owner []string
	ttl := ""
	for !s.end() {
		blank := s.text[s.at] == ' ' || s.text[s.at] == '\t'
		start, line := s.at, s.line
		words, err := s.entry()
		if err != nil {
			return nil, err
		}
		if len(words) == 0 {
			continue
		}
		if w := strings.ToUpper(words[0]); w[0] == '$' {
			switch {
			case w == "$TTL" && !blank:
				ttl = strings.Join(words[1:], " ") // Knot knows what is wrong with it
			case w == "$ORIGIN" && !blank && len(words) == 2:
				if origin, err = labels(words[1], origin); err != nil {
					return nil, ContentError{line, err.Error()}
				}
			case w == "$INCLUDE":
				return nil, ContentError{line, "$INCLUDE is not possible, a zone is one text"}
			default:
				return nil, ContentError{line, words[0] + " is not possible here"}
			}
			continue
		}
		if !blank {
			if owner, err = labels(words[0], origin); err != nil {
				return nil, ContentError{line, err.Error()}
			}
			if !inside(owner, apex) {
				return nil, ContentError{line, fmt.Sprintf("%s is not in the zone %s", words[0], zone)}
			}
			words = words[1:]
		} else if owner == nil {
			return nil, ContentError{line, "the first record has no name"}
		}
		if err := f(entry{start: start, end: s.at, line: line, blank: blank, owner: owner, apex: apex, origin: origin, ttl: ttl, kind: recordType(words), words: words}); err != nil {
			return nil, err
		}
	}
	return origin, nil
}

var signing = map[string]bool{"RRSIG": true, "NSEC": true, "NSEC3": true, "NSEC3PARAM": true, "DNSKEY": true}

// numbered are other names for the same types (RFC 3597).
var numbered = map[string]string{
	"TYPE1": "A", "TYPE2": "NS", "TYPE5": "CNAME", "TYPE6": "SOA", "TYPE12": "PTR", "TYPE13": "HINFO", "TYPE14": "MINFO", "TYPE15": "MX", "TYPE16": "TXT",
	"TYPE17": "RP", "TYPE18": "AFSDB", "TYPE21": "RT", "TYPE25": "KEY", "TYPE28": "AAAA", "TYPE29": "LOC", "TYPE33": "SRV", "TYPE35": "NAPTR", "TYPE36": "KX",
	"TYPE37": "CERT", "TYPE39": "DNAME", "TYPE42": "APL", "TYPE43": "DS", "TYPE44": "SSHFP", "TYPE45": "IPSECKEY", "TYPE46": "RRSIG", "TYPE47": "NSEC",
	"TYPE48": "DNSKEY", "TYPE49": "DHCID", "TYPE50": "NSEC3", "TYPE51": "NSEC3PARAM", "TYPE52": "TLSA", "TYPE53": "SMIMEA", "TYPE59": "CDS", "TYPE60": "CDNSKEY",
	"TYPE61": "OPENPGPKEY", "TYPE62": "CSYNC", "TYPE63": "ZONEMD", "TYPE64": "SVCB", "TYPE65": "HTTPS", "TYPE99": "SPF", "TYPE104": "NID", "TYPE105": "L32",
	"TYPE106": "L64", "TYPE107": "LP", "TYPE108": "EUI48", "TYPE109": "EUI64", "TYPE256": "URI", "TYPE257": "CAA",
}

// typeName returns the usual name of a type. Knot ignores zeros in front of its number.
func typeName(w string) string {
	w = strings.ToUpper(w)
	if n, ok := strings.CutPrefix(w, "TYPE"); ok {
		if n = strings.TrimLeft(n, "0"); n != "" {
			w = "TYPE" + n
		}
	}
	return cmp.Or(numbered[w], w)
}

// recordType finds the type after the TTL and the class, which may have any order.
func recordType(words []string) string {
	for _, w := range words {
		w = strings.ToUpper(w)
		if w[0] >= '0' && w[0] <= '9' || w == "IN" {
			continue
		}
		return typeName(w)
	}
	return ""
}

// scanner splits the text of a zone into words (RFC 1035, 5.1).
type scanner struct {
	text string
	at   int
	line int
}

func (s *scanner) end() bool { return s.at >= len(s.text) }

// entry returns the words of the next record or directive. Parentheses continue it on
// other lines.
func (s *scanner) entry() (words []string, err error) {
	open, start := false, s.at
	for !s.end() {
		switch c := s.text[s.at]; {
		case c == '\n':
			s.at++
			s.line++
			if !open {
				return words, nil
			}
			start = s.at
		case c == '\r':
			if !strings.HasPrefix(s.text[s.at:], "\r\n") {
				return nil, ContentError{s.line, "a carriage return without a line feed"}
			}
			s.at++
		case c == ' ' || c == '\t':
			s.at++
		case c == ';':
			for !s.end() && s.text[s.at] != '\n' {
				s.at++
			}
		case c == '(' || c == ')':
			if open == (c == '(') {
				return nil, ContentError{s.line, "parentheses that do not match"}
			}
			open = !open
			s.at++
		case c < ' ' || c == 0x7f:
			return nil, ContentError{s.line, "a control character"}
		default:
			// Should Knot ever see the beginning of an entry where this does not.
			if c == '$' && open && strings.TrimSpace(s.text[start:s.at]) == "" {
				return nil, ContentError{s.line, "a line in parentheses begins with $"}
			}
			w, err := s.word()
			if err != nil {
				return nil, err
			}
			words = append(words, w)
		}
	}
	if open {
		return nil, ContentError{s.line, "a parenthesis that is never closed"}
	}
	return words, nil
}

// word returns a word as it is written. It is never empty.
func (s *scanner) word() (string, error) {
	start, quoted := s.at, false
	for ; !s.end(); s.at++ {
		switch c := s.text[s.at]; {
		case c == '\n' || c == '\r':
			if quoted {
				return "", ContentError{s.line, "a quotation mark that is never closed"}
			}
			return s.text[start:s.at], nil
		case c == '\\':
			if s.at++; s.end() || s.text[s.at] < ' ' {
				return "", ContentError{s.line, "a backslash at the end of the line"}
			}
		case c == '"':
			quoted = !quoted
		case !quoted && strings.IndexByte(" \t;()", c) >= 0:
			return s.text[start:s.at], nil
		}
	}
	if quoted {
		return "", ContentError{s.line, "a quotation mark that is never closed"}
	}
	return s.text[start:s.at], nil
}

// maxNameSize is the size of a name in a message, with a length for each label and the end.
const maxNameSize = 255

// labels returns the parts of a name in lower case, without escapes.
func labels(name string, origin []string) ([]string, error) {
	if name == "@" {
		return origin, nil
	}
	if name == "." {
		return []string{}, nil
	}
	bad := fmt.Errorf("%s is not a name", name)
	var out []string
	var label []byte
	absolute := false
	for i := 0; i < len(name); i++ {
		c := name[i]
		absolute = false
		switch c {
		case '"':
			return nil, bad
		case '.':
			if len(label) == 0 {
				return nil, bad
			}
			out, label, absolute = append(out, string(label)), nil, true
			continue
		case '\\':
			if i++; i == len(name) {
				return nil, bad
			}
			if c = name[i]; c >= '0' && c <= '9' {
				if i+3 > len(name) {
					return nil, bad
				}
				n, err := strconv.ParseUint(name[i:i+3], 10, 8)
				if err != nil {
					return nil, bad
				}
				c, i = byte(n), i+2
			}
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		label = append(label, c)
	}
	if !absolute {
		out = append(append(out, string(label)), origin...)
	}
	size := 1
	for _, l := range out {
		size += 1 + len(l)
	}
	if size > maxNameSize { // else a relative origin could grow with every line
		return nil, fmt.Errorf("a name has more than %d bytes", maxNameSize)
	}
	return out, nil
}

// inside tells whether a name is that of the zone or below it.
func inside(name, apex []string) bool {
	if len(name) < len(apex) {
		return false
	}
	for i, l := range name[len(name)-len(apex):] {
		if l != apex[i] {
			return false
		}
	}
	return true
}

var (
	lineError = regexp.MustCompile(`line (\d+) \((.*)\)\n`)
	nameError = regexp.MustCompile(`(?m)^\[(\S+)\.\] (.+)$`)
)

// forKnot is the text as Knot can read it: only with the line ends of Unix.
func forKnot(text string) []byte { return []byte(strings.ReplaceAll(text, "\r\n", "\n")) }

// Check tells what is wrong with the contents of a zone. It writes them to a directory that
// must be nobody else's: what others can fill up would be in the way.
func Check(ctx context.Context, dir, zone, text string) error {
	if _, err := check(zone, text); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "zone-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.Write(forKnot(text))
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := output(exec.CommandContext(ctx, "kzonecheck", "-v", "-j", "1", "-o", zone, f.Name()))
	var exit *exec.ExitError
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil || !errors.As(err, &exit):
		return fmt.Errorf("cannot check the zone: %w", err)
	}
	var errs []error
	for _, m := range lineError.FindAllSubmatch(out, maxReported) {
		n, _ := strconv.Atoi(string(m[1]))
		errs = append(errs, ContentError{n, string(m[2])})
	}
	if len(errs) == 0 {
		for _, m := range nameError.FindAllSubmatch(out, maxReported) {
			errs = append(errs, ContentError{What: fmt.Sprintf("%s: %s", m[1], m[2])})
		}
	}
	if len(errs) == 0 {
		errs = append(errs, ContentError{What: "the zone is not valid: " + clean(string(out))})
	}
	return errors.Join(errs...)
}
