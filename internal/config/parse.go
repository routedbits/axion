package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/routedbits/axion/internal/schema"
)

// maxDepth bounds nesting of untrusted input.
const maxDepth = 32

type token struct {
	text   string
	line   int
	quoted bool
}

func (t token) is(s string) bool { return !t.quoted && t.text == s }

func tokenize(in string) ([]token, error) {
	var out []token
	line := 1
	for i := 0; i < len(in); {
		c := in[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '#':
			for i < len(in) && in[i] != '\n' {
				i++
			}
		case strings.HasPrefix(in[i:], "/*"):
			end := strings.Index(in[i+2:], "*/")
			if end < 0 {
				return nil, fmt.Errorf("line %d: comment is not closed", line)
			}
			line += strings.Count(in[i:i+2+end], "\n")
			i += end + 4
		case strings.IndexByte("{}[];", c) >= 0:
			out = append(out, token{text: string(c), line: line})
			i++
		case c == '"':
			var b strings.Builder
			start := line
			for i++; ; i++ {
				if i >= len(in) || in[i] == '\n' {
					return nil, fmt.Errorf("line %d: string is not closed", start)
				}
				if in[i] == '"' {
					i++
					break
				}
				c := in[i]
				if c == '\\' && i+1 < len(in) {
					// Other backslashes are kept, for regular expressions.
					switch in[i+1] {
					case '\\', '"':
						i++
						c = in[i]
					case 'n':
						i++
						c = '\n'
					}
				}
				b.WriteByte(c)
			}
			out = append(out, token{b.String(), line, true})
		default:
			start := i
			for i < len(in) && strings.IndexByte(" \t\r\n{}[];\"", in[i]) < 0 {
				i++
			}
			out = append(out, token{text: in[start:i], line: line})
		}
	}
	return out, nil
}

// Words splits a command line into words, honouring quotes. Brackets around
// value lists are dropped.
func Words(line string) ([]string, error) {
	toks, err := tokenize(line)
	if err != nil {
		return nil, errors.New(strings.TrimPrefix(err.Error(), "line 1: "))
	}
	var out []string
	for _, t := range toks {
		if t.is("[") || t.is("]") {
			continue
		}
		if t.is("{") || t.is("}") || t.is(";") {
			return nil, fmt.Errorf("unexpected %q", t.text)
		}
		out = append(out, t.text)
	}
	return out, nil
}

// ParseText merges hierarchical text into the tree.
func (n *Node) ParseText(in string) error {
	toks, err := tokenize(in)
	if err != nil {
		return err
	}
	p := parser{toks: toks, root: n}
	return p.block(nil, 0)
}

type parser struct {
	toks []token
	pos  int
	root *Node
}

func (p *parser) block(path []string, depth int) error {
	if depth > maxDepth {
		return errors.New("configuration is nested too deeply")
	}
	for p.pos < len(p.toks) {
		if t := p.toks[p.pos]; t.is("}") {
			if depth == 0 {
				return fmt.Errorf("line %d: unexpected \"}\"", t.line)
			}
			return nil
		}
		if err := p.statement(path, depth); err != nil {
			return err
		}
	}
	if depth > 0 {
		return errors.New("unexpected end of configuration: missing \"}\"")
	}
	return nil
}

func (p *parser) statement(path []string, depth int) error {
	full := path[:len(path):len(path)]
	line, inList := p.toks[p.pos].line, false
	fail := func(err error) error { return fmt.Errorf("line %d: %w", line, err) }
	for ; p.pos < len(p.toks); p.pos++ {
		t := p.toks[p.pos]
		switch {
		case t.is("["):
			if inList {
				return fail(errors.New("unexpected \"[\""))
			}
			inList = true
		case t.is("]"):
			if !inList {
				return fail(errors.New("unexpected \"]\""))
			}
			inList = false
		case inList && !t.quoted && strings.ContainsAny(t.text, "{};"):
			return fail(errors.New("missing \"]\""))
		case t.is(";"):
			p.pos++
			if len(full) == len(path) {
				return nil // stray semicolon
			}
			if err := p.root.Set(full); err != nil {
				return fail(err)
			}
			return nil
		case t.is("{"):
			if len(full) == len(path) {
				return fail(errors.New("unexpected \"{\""))
			}
			p.pos++
			// Creates list entries that have an empty block and rejects
			// unknown names where they are written.
			if err := p.root.set(full, true); err != nil {
				return fail(shorten(fmt.Errorf("%s: %w", strings.Join(shown(p.root.Schema, full), " "), err), full...))
			}
			if err := p.block(full, depth+1); err != nil {
				return err
			}
			p.pos++ // the closing brace
			return nil
		case t.is("}"):
			return fail(errors.New("missing \";\""))
		default:
			full = append(full, t.text)
		}
	}
	return fail(errors.New("missing \";\""))
}

// ParseSet merges a list of "set" and "delete" commands into the tree.
func (n *Node) ParseSet(in string) error {
	for i, line := range strings.Split(in, "\n") {
		w, err := Words(line)
		if err == nil && len(w) > 0 {
			switch w[0] {
			case "set":
				err = n.Set(w[1:])
			case "delete":
				err = n.Delete(w[1:])
			default:
				err = shorten(fmt.Errorf("expected \"set\" or \"delete\", got %q", w[0]), w[0])
			}
		}
		if err != nil {
			return fmt.Errorf("line %d: %w", i+1, err)
		}
	}
	return nil
}

// ParseJSON merges the output of JSON into the tree.
func (n *Node) ParseJSON(in []byte) error {
	var v map[string]any
	if err := json.Unmarshal(in, &v); err != nil {
		return err
	}
	return n.fromJSON(nil, v)
}

func (n *Node) fromJSON(path []string, v map[string]any) error {
	names := make([]string, 0, len(v))
	for name := range v {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if name == "name" {
			continue
		}
		p := append(path[:len(path):len(path)], name)
		if err := n.jsonValue(p, v[name]); err != nil {
			return err
		}
	}
	return nil
}

func (n *Node) jsonValue(path []string, v any) error {
	bad := func() error {
		return shorten(fmt.Errorf("%s: unexpected JSON value", strings.Join(path, " ")), path...)
	}
	switch v := v.(type) {
	case bool:
		if !v {
			return bad()
		}
		return n.Set(path)
	case string:
		return n.Set(append(path, v))
	case float64:
		return n.Set(append(path, fmt.Sprintf("%.0f", v)))
	case map[string]any:
		if err := n.set(path, true); err != nil {
			return shorten(fmt.Errorf("%s: %w", strings.Join(shown(n.Schema, path), " "), err), path...)
		}
		return n.fromJSON(path, v)
	case []any:
		for _, e := range v {
			switch e := e.(type) {
			case string:
				if err := n.Set(append(path, e)); err != nil {
					return err
				}
			case map[string]any:
				key, ok := e["name"].(string)
				if !ok {
					return fmt.Errorf("%s: list entry without \"name\"", strings.Join(path, " "))
				}
				p := append(path[:len(path):len(path)], key)
				if err := n.Set(p); err != nil {
					return err
				}
				if err := n.fromJSON(p, e); err != nil {
					return err
				}
			default:
				return bad()
			}
		}
		return nil
	default:
		return bad()
	}
}

// Validate checks what the schema can express beyond single values: required
// leaves and references to other parts of the configuration.
func Validate(root *Node) []error {
	var errs []error
	var walk func(n *Node, path string)
	walk = func(n *Node, path string) {
		for _, s := range n.Schema.Children {
			if s.Required && n.find(s.Name, "") == nil {
				errs = append(errs, fmt.Errorf("%s: missing mandatory statement %q", path, s.Name))
			}
		}
		for _, c := range n.Children {
			p := strings.TrimSpace(path + " " + c.Schema.Name + " " + c.Key)
			p = strings.TrimSpace(p)
			if ref := c.Schema.Ref; ref != nil {
				for _, v := range c.Values {
					if c.Schema.RefName != nil {
						if v = c.Schema.RefName(v); v == "" {
							continue
						}
					}
					if root.Get(ref[:len(ref)-1]...).Entry(ref[len(ref)-1], v) == nil {
						errs = append(errs, fmt.Errorf("%s: %s %q is not defined", p, ref[len(ref)-1], v))
					}
				}
			}
			walk(c, p)
		}
	}
	walk(root, "")
	return errs
}

// Candidate is a possible next word, for completion.
type Candidate struct {
	Word string `json:"word"`
	Help string `json:"help"`
}

// Complete lists what may follow path. Words in angle brackets describe a
// value rather than name one.
func Complete(root *Node, path []string) []Candidate {
	s, n := root.Schema, root
	for len(path) > 0 {
		s = s.Child(path[0])
		if s == nil {
			return nil
		}
		path = path[1:]
		key := ""
		switch s.Kind {
		case schema.Container:
		case schema.List:
			if len(path) == 0 {
				var out []Candidate
				for _, e := range n.Entries(s.Name) {
					out = append(out, Candidate{e.Key, "configured " + s.Name})
				}
				return append(out, typeCandidates(s)...)
			}
			key, path = path[0], path[1:]
			if k, err := s.Type.Parse(key); err == nil {
				key = k
			}
		case schema.Flag:
			return nil
		default:
			if len(path) > 0 && s.Kind == schema.Leaf {
				return nil
			}
			var out []Candidate
			if s.Ref != nil {
				for _, e := range root.Get(s.Ref[:len(s.Ref)-1]...).Entries(s.Ref[len(s.Ref)-1]) {
					out = append(out, Candidate{e.Key, "defined " + e.Schema.Name})
				}
			}
			return append(out, typeCandidates(s)...)
		}
		n = n.Entry(s.Name, key)
	}
	out := make([]Candidate, 0, len(s.Children))
	for _, c := range s.Children {
		out = append(out, Candidate{c.Name, c.Help})
	}
	return out
}

func typeCandidates(s *schema.Node) []Candidate {
	if e, ok := s.Type.(schema.Enumerated); ok {
		var out []Candidate
		for _, v := range e.Values() {
			out = append(out, Candidate{v, s.Help})
		}
		return out
	}
	return []Candidate{{s.Type.Hint(), s.Help}}
}
