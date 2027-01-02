package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/routedbits/axion/internal/schema"
)

var errNoEntry = errors.New("only what has a name can be renamed or copied")

// Rename gives the list entry named by path the name, and maybe the place, in to. What
// refers to it follows; the paths of these statements are returned. n is the root, and may
// be left half changed by an error.
func (n *Node) Rename(path, to []string) (references []string, err error) {
	return n.transfer(path, to, true)
}

// Copy adds a copy of the list entry named by path.
func (n *Node) Copy(path, to []string) error {
	_, err := n.transfer(path, to, false)
	return err
}

func (n *Node) transfer(path, to []string, rename bool) (changed []string, err error) {
	defer func() { err = shorten(err, slices.Concat(path, to)...) }()
	from, s, key, err := n.entry(path, false)
	if err != nil {
		return nil, err
	}
	old := from.find(s.Name, key)
	if old == nil {
		return nil, fmt.Errorf("%s: %w", strings.Join(path, " "), ErrNotFound)
	}
	if rename && s.Fixed {
		return nil, fmt.Errorf("a %s cannot be renamed, as other statements have its name in their text; it can be copied", s.Name)
	}
	path = canonical(path, key)
	if len(to) > len(path) && slices.Equal(to[:len(path)], path) {
		return nil, errors.New("the target is inside of what is renamed or copied")
	}
	into, ts, name, err := n.entry(to, true)
	switch {
	case err != nil:
		return nil, err
	case ts.Name != s.Name:
		return nil, fmt.Errorf("%s: a %s cannot become a %s", strings.Join(to, " "), s.Name, ts.Name)
	case into.find(ts.Name, name) != nil:
		return nil, fmt.Errorf("%s exists already", strings.Join(to, " "))
	}
	to = canonical(to, name)
	c, err := old.as(ts, name)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", strings.Join(to, " "), err)
	}
	at := slices.Index(from.Children, old)
	switch {
	case into == from && rename:
		from.Children[at] = c
	case into == from:
		from.Children = slices.Insert(from.Children, at+1, c)
	default:
		into.attach(c)
		if rename {
			if err := n.Delete(path); err != nil {
				return nil, err
			}
		}
	}
	if !rename {
		return nil, nil
	}
	return n.repoint(path, to)
}

// canonical is a path to a list entry with its name as it is stored.
func canonical(path []string, key string) []string {
	return append(slices.Clone(path[:len(path)-1]), key)
}

// entry returns the parent, the schema and the name of the list entry that a path names. If
// it is to be made, containers on the way are, but not other entries: their name may be a
// typing error.
func (n *Node) entry(path []string, create bool) (parent *Node, s *schema.Node, key string, err error) {
	parent = n
	for rest := path; ; {
		if len(rest) == 0 {
			return nil, nil, "", errNoEntry
		}
		at := len(path) - len(rest)
		if s, key, rest, err = parent.match(rest); err != nil {
			return nil, nil, "", fmt.Errorf("%s: %w", strings.Join(path[:at+1], " "), err)
		}
		if s.Kind != schema.Container && (s.Kind != schema.List || key == "") {
			return nil, nil, "", errNoEntry
		}
		if s.Kind == schema.List && len(rest) == 0 {
			return parent, s, key, nil
		}
		next := parent.find(s.Name, key)
		if next == nil && create && s.Kind == schema.Container {
			next = parent.ensure(s, "")
		}
		if next == nil {
			return nil, nil, "", fmt.Errorf("%s: %w", strings.Join(path[:len(path)-len(rest)], " "), ErrNotFound)
		}
		parent = next
	}
}

// as returns a copy for another place in the schema. Errors name a statement and not its
// value, which may be a secret.
func (n *Node) as(s *schema.Node, key string) (*Node, error) {
	c := &Node{Schema: s, Key: key, Values: slices.Clone(n.Values)}
	for _, child := range n.Children {
		cs := s.Child(child.Schema.Name)
		if cs == nil || cs.Kind != child.Schema.Kind {
			return nil, fmt.Errorf("there is no %s at this place", child.Schema.Name)
		}
		if cs != child.Schema {
			values := child.Values
			if cs.Kind == schema.List {
				values = []string{child.Key}
			}
			for _, v := range values {
				if x, err := cs.Type.Parse(v); err != nil || x != v {
					return nil, fmt.Errorf("the value of %s is not possible at this place", child.Schema.Name)
				}
			}
		}
		cc, err := child.as(cs, child.Key)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", strings.TrimSpace(child.Schema.Name+" "+child.Key), err)
		}
		c.Children = append(c.Children, cc)
	}
	return c, nil
}

// repoint changes all values that refer to something at or below a path.
func (n *Node) repoint(from, to []string) (changed []string, err error) {
	var walk func(n *Node, path []string) error
	walk = func(n *Node, path []string) error {
		for _, c := range n.Children {
			here := append(slices.Clone(path), c.Schema.Name)
			hit := false
			for i, v := range c.Values {
				if x := follow(c.Schema, v, from, to); x != v {
					if _, err := c.Schema.Type.Parse(x); err != nil {
						return fmt.Errorf("%s: %w", strings.Join(here, " "), err)
					}
					c.Values[i], hit = x, true
				}
			}
			if c.Key != "" {
				if x := follow(c.Schema, c.Key, from, to); x != c.Key {
					if n.find(c.Schema.Name, x) != nil {
						return fmt.Errorf("%s %s exists already", strings.Join(here, " "), x)
					}
					if _, err := c.Schema.Type.Parse(x); err != nil {
						return fmt.Errorf("%s: %w", strings.Join(here, " "), err)
					}
					c.Key, hit = x, true
				}
				here = append(here, c.Key)
			}
			if hit { // the new name may have been there already
				seen := map[string]bool{}
				c.Values = slices.DeleteFunc(c.Values, func(v string) bool { twice := seen[v]; seen[v] = true; return twice })
				changed = append(changed, strings.Join(here, " "))
			}
			if err := walk(c, here); err != nil {
				return err
			}
		}
		return nil
	}
	return changed, walk(n, nil)
}

// follow returns a value of s after what is at one path has moved to another.
func follow(s *schema.Node, v string, from, to []string) string {
	if p, ok := s.Type.(schema.Pointer); ok {
		if t := p.Target(v); len(t) >= len(from) && slices.Equal(t[:len(from)], from) {
			return p.Retarget(v, append(slices.Clone(to), t[len(from):]...))
		}
		return v
	}
	if s.Ref == nil || len(from) != len(s.Ref)+1 || !slices.Equal(from[:len(s.Ref)], s.Ref) || len(to) != len(from) || !slices.Equal(to[:len(s.Ref)], s.Ref) {
		return v
	}
	name := v
	if s.RefName != nil {
		name = s.RefName(v)
	}
	if rest, ok := strings.CutPrefix(v, name); ok && name == from[len(from)-1] {
		return to[len(to)-1] + rest
	}
	return v
}
