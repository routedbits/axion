// Package config holds configuration trees and their text representations.
package config

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/routedbits/axion/internal/schema"
)

// ErrNotFound is returned when a path names nothing in the tree.
var ErrNotFound = errors.New("statement not found")

// Node is one configured statement. Children are kept in schema order; entries
// of the same list keep the order in which the user put them.
type Node struct {
	Schema   *schema.Node
	Key      string   // list entries only
	Values   []string // Leaf: one, LeafList: one or more
	Children []*Node
}

// New returns an empty configuration for a schema root.
func New(root *schema.Node) *Node { return &Node{Schema: root} }

// Clone returns a deep copy.
func (n *Node) Clone() *Node {
	c := *n
	c.Values = slices.Clone(n.Values)
	c.Children = make([]*Node, len(n.Children))
	for i, ch := range n.Children {
		c.Children[i] = ch.Clone()
	}
	return &c
}

// Equal reports whether two trees hold the same configuration.
func (n *Node) Equal(o *Node) bool { return Text(n, Options{}) == Text(o, Options{}) }

// Set adds or replaces the statement named by path. Errors do not contain
// values that are secret, or may be: they are logged, and shown to users who
// may not see them. The same is true for Delete and Lookup.
func (n *Node) Set(path []string) error {
	if err := n.set(path, false); err != nil {
		return shorten(fmt.Errorf("%s: %w", strings.Join(shown(n.Schema, path), " "), err), path...)
	}
	return nil
}

// confidential tells whether a value must not be shown. What is stored in
// another form, such as a password, is a secret before that.
func confidential(s *schema.Node) bool { return s.Secret || s.Transform != nil }

// shown returns the part of a path that may be in an error. Several values are left out: they
// may be the lines of a key without quotes.
func shown(s *schema.Node, path []string) []string {
	for i := 0; i < len(path); i++ {
		c := s.Child(path[i])
		last := c == nil || c.Kind != schema.Container && c.Kind != schema.List
		hide := c == nil || confidential(c) || last && i+2 < len(path)
		switch {
		case hide && i+1 < len(path):
			return append(slices.Clone(path[:i+1]), "...")
		case hide || last:
			return path
		case c.Kind == schema.List:
			i++
		}
		s = c
	}
	return path
}

func (n *Node) set(path []string, allowEmpty bool) error {
	if len(path) == 0 {
		if allowEmpty || n.Schema.Kind == schema.List {
			return nil
		}
		return errors.New("incomplete statement")
	}
	s := n.Schema.Child(path[0])
	if s == nil {
		return fmt.Errorf("unknown statement %q", path[0])
	}
	args := path[1:]
	switch s.Kind {
	case schema.Container:
		return n.descend(s, "", args, allowEmpty)
	case schema.List:
		if len(args) == 0 {
			if allowEmpty {
				return nil
			}
			return errors.New("incomplete statement: missing " + s.Type.Hint())
		}
		key, err := s.Type.Parse(args[0])
		if err != nil {
			return err
		}
		return n.descend(s, key, args[1:], allowEmpty)
	case schema.Flag:
		if len(args) > 0 {
			return fmt.Errorf("unexpected %q", args[0])
		}
		n.ensure(s, "")
		return nil
	default:
		return n.setValues(s, args)
	}
}

// descend applies the rest of a path below a child, creating the child only if
// that succeeds, so a rejected statement leaves no debris behind.
func (n *Node) descend(s *schema.Node, key string, rest []string, allowEmpty bool) error {
	if c := n.find(s.Name, key); c != nil {
		return c.set(rest, allowEmpty)
	}
	c := &Node{Schema: s, Key: key}
	if err := c.set(rest, allowEmpty); err != nil {
		return err
	}
	if s.Kind == schema.List || len(c.Children) > 0 {
		n.attach(c)
	}
	return nil
}

func (n *Node) setValues(s *schema.Node, args []string) error {
	if len(args) == 0 {
		return errors.New("incomplete statement: missing " + s.Type.Hint())
	}
	if s.Kind == schema.Leaf && len(args) > 1 {
		return errors.New("unexpected text after the value")
	}
	vals := make([]string, 0, len(args))
	for _, a := range args {
		v, err := s.Type.Parse(a)
		if err != nil && confidential(s) && strings.Contains(err.Error(), strings.Trim(strconv.Quote(a), `"`)) {
			err = errors.New("not a valid " + strings.Trim(s.Type.Hint(), "<>"))
		}
		if err != nil {
			return err
		}
		vals = append(vals, v)
	}
	if s.Transform != nil {
		leaf, stored, err := s.Transform(vals[0])
		if err != nil {
			return err
		}
		return n.set([]string{leaf, stored}, false)
	}
	c := n.ensure(s, "")
	if s.Kind == schema.Leaf {
		c.Values = vals
		return nil
	}
	for _, v := range vals {
		if !slices.Contains(c.Values, v) {
			c.Values = append(c.Values, v)
		}
	}
	return nil
}

func (n *Node) find(name, key string) *Node {
	for _, c := range n.Children {
		if c.Schema.Name == name && c.Key == key {
			return c
		}
	}
	return nil
}

func (n *Node) ensure(s *schema.Node, key string) *Node {
	c := n.find(s.Name, key)
	if c == nil {
		c = &Node{Schema: s, Key: key}
		n.attach(c)
	}
	return c
}

func (n *Node) attach(c *Node) {
	order := func(s *schema.Node) int { return slices.Index(n.Schema.Children, s) }
	at := len(n.Children)
	for at > 0 && order(n.Children[at-1].Schema) > order(c.Schema) {
		at--
	}
	n.Children = slices.Insert(n.Children, at, c)
}

// match splits off the first statement of a path. key is "" for a bare list.
func (n *Node) match(path []string) (s *schema.Node, key string, rest []string, err error) {
	if s = n.Schema.Child(path[0]); s == nil {
		return nil, "", nil, fmt.Errorf("unknown statement %q", path[0])
	}
	rest = path[1:]
	if s.Kind == schema.List && len(rest) > 0 {
		if key, err = s.Type.Parse(rest[0]); err != nil {
			return nil, "", nil, err
		}
		rest = rest[1:]
	}
	return s, key, rest, nil
}

// Delete removes the statement named by path. Containers left empty go too.
func (n *Node) Delete(path []string) error {
	if len(path) == 0 {
		n.Children = nil
		return nil
	}
	if err := n.del(path); err != nil {
		return shorten(fmt.Errorf("%s: %w", strings.Join(shown(n.Schema, path), " "), err), path...)
	}
	return nil
}

func (n *Node) del(path []string) error {
	s, key, rest, err := n.match(path)
	if err != nil {
		return err
	}
	if s.Kind == schema.List && key == "" {
		before := len(n.Children)
		n.Children = slices.DeleteFunc(n.Children, func(c *Node) bool { return c.Schema.Name == s.Name })
		if len(n.Children) == before {
			return ErrNotFound
		}
		return nil
	}
	c := n.find(s.Name, key)
	if c == nil {
		return ErrNotFound
	}
	if len(rest) > 0 {
		switch s.Kind {
		case schema.Container, schema.List:
			err = c.del(rest)
		default:
			err = c.delValues(rest)
		}
		if err != nil {
			return err
		}
		if s.Kind == schema.List || len(c.Children)+len(c.Values) > 0 {
			return nil
		}
	}
	n.Children = slices.DeleteFunc(n.Children, func(x *Node) bool { return x == c })
	return nil
}

func (n *Node) delValues(vals []string) error {
	for _, v := range vals {
		if n.Schema.Kind == schema.Flag {
			return fmt.Errorf("unexpected %q", v)
		}
		if p, err := n.Schema.Type.Parse(v); err == nil {
			v = p
		}
		i := slices.Index(n.Values, v)
		if i < 0 {
			return ErrNotFound
		}
		n.Values = slices.Delete(n.Values, i, i+1)
	}
	return nil
}

// Move places the list entry named by path before or after a sibling.
func (n *Node) Move(path []string, sibling string, after bool) (err error) {
	defer func() { err = shorten(err, path...) }()
	if len(path) < 2 {
		return errors.New("only list entries can be moved")
	}
	parent, err := n.Lookup(path[:len(path)-2])
	if err != nil {
		return err
	}
	s, key, _, err := parent.match(path[len(path)-2:])
	if err != nil {
		return err
	}
	if s.Kind != schema.List {
		return errors.New("only list entries can be moved")
	}
	c, ref := parent.find(s.Name, key), parent.find(s.Name, sibling)
	if c == nil || ref == nil {
		return ErrNotFound
	}
	if c == ref {
		return nil
	}
	parent.Children = slices.DeleteFunc(parent.Children, func(x *Node) bool { return x == c })
	at := slices.Index(parent.Children, ref)
	if after {
		at++
	}
	parent.Children = slices.Insert(parent.Children, at, c)
	return nil
}

// Lookup returns the single node named by path.
func (n *Node) Lookup(path []string) (*Node, error) {
	cur := n
	for len(path) > 0 {
		s, key, rest, err := cur.match(path)
		if err != nil {
			return nil, shorten(err, path...)
		}
		next := cur.find(s.Name, key)
		if next == nil {
			return nil, shorten(fmt.Errorf("%s: %w", strings.Join(shown(cur.Schema, path), " "), ErrNotFound), path...)
		}
		cur, path = next, rest
	}
	return cur, nil
}

// The accessors below are for features reading a configuration. They accept a
// nil receiver, so optional parts need no checks.

// Get returns a child container or leaf, or nil.
func (n *Node) Get(names ...string) *Node {
	for _, name := range names {
		if n == nil {
			return nil
		}
		n = n.find(name, "")
	}
	return n
}

// Entries returns the entries of a child list in order.
func (n *Node) Entries(name string) []*Node {
	if n == nil {
		return nil
	}
	var out []*Node
	for _, c := range n.Children {
		if c.Schema.Name == name {
			out = append(out, c)
		}
	}
	return out
}

// Entry returns one entry of a child list, or nil.
func (n *Node) Entry(name, key string) *Node {
	if n == nil {
		return nil
	}
	return n.find(name, key)
}

// Has reports whether a child exists.
func (n *Node) Has(name string) bool { return n.Get(name) != nil }

// Str returns the value of a child leaf, or "".
func (n *Node) Str(name string) string {
	if c := n.Get(name); c != nil && len(c.Values) > 0 {
		return c.Values[0]
	}
	return ""
}

// Int returns the value of a numeric child leaf, or def when it is not set.
func (n *Node) Int(name string, def int) int {
	if v, err := strconv.Atoi(n.Str(name)); err == nil {
		return v
	}
	return def
}

// Strs returns the values of a child leaf-list.
func (n *Node) Strs(name string) []string {
	if c := n.Get(name); c != nil {
		return c.Values
	}
	return nil
}
