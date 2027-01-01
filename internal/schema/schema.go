// Package schema describes the configuration language as data. Everything that
// works on configuration (parsing, formatting, completion, validation) is
// driven by it, so a feature only has to declare its nodes.
package schema

import "fmt"

// Kind says what a node holds.
type Kind int

// Node kinds.
const (
	Container Kind = iota // fixed set of children
	List                  // entries identified by a key, each with children
	Leaf                  // exactly one value
	LeafList              // an ordered set of values
	Flag                  // present or absent
)

// Node is one statement of the configuration language.
type Node struct {
	Name     string
	Help     string
	Kind     Kind
	Type     Type // value type, or key type of a List
	Children []*Node

	// Grouped lists print as "name { key { ... } }" instead of "name key { ... }".
	Grouped bool
	// Required leaves must be set whenever their parent exists.
	Required bool
	// Secret values are hidden from users who may not see them.
	Secret bool
	// Ref names a List elsewhere (by path) that must contain the value.
	Ref []string
	// Fixed entries of a List cannot be renamed, because their names are parts of other
	// values in ways that nobody follows.
	Fixed bool
	// RefName extracts the entry's name from a value that is more than a
	// name. An empty result means that the value cannot be checked yet.
	RefName func(value string) string
	// Transform rewrites a leaf when it is set, e.g. to hash a password. It
	// returns the sibling leaf to store in and the value to store.
	Transform func(value string) (leaf, stored string, err error)
}

// NewLeaf returns a node with one value.
func NewLeaf(name, help string, t Type) *Node {
	return &Node{Name: name, Help: help, Kind: Leaf, Type: t}
}

// NewLeafList returns a node with any number of values.
func NewLeafList(name, help string, t Type) *Node {
	return &Node{Name: name, Help: help, Kind: LeafList, Type: t}
}

// NewFlag returns a node that is there or not.
func NewFlag(name, help string) *Node {
	return &Node{Name: name, Help: help, Kind: Flag}
}

// NewContainer returns a node that groups others.
func NewContainer(name, help string, children ...*Node) *Node {
	return &Node{Name: name, Help: help, Children: children}
}

// NewList returns a node with entries that have a key each.
func NewList(name, help string, key Type, children ...*Node) *Node {
	return &Node{Name: name, Help: help, Kind: List, Type: key, Children: children}
}

// Child returns the named child, or nil.
func (n *Node) Child(name string) *Node {
	for _, c := range n.Children {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// Merge builds a root from the top-level nodes of several features. Containers
// of the same name are combined; any other clash is a programming error.
func Merge(sets ...[]*Node) (*Node, error) {
	root := &Node{Kind: Container}
	for _, set := range sets {
		if err := mergeInto(root, set); err != nil {
			return nil, err
		}
	}
	return root, check(root, "")
}

func mergeInto(dst *Node, nodes []*Node) error {
	for _, n := range nodes {
		have := dst.Child(n.Name)
		if have == nil {
			c := *n
			c.Children = append([]*Node(nil), n.Children...)
			dst.Children = append(dst.Children, &c)
			continue
		}
		if have.Kind != Container || n.Kind != Container {
			return fmt.Errorf("schema: %q is defined twice", n.Name)
		}
		if err := mergeInto(have, n.Children); err != nil {
			return err
		}
	}
	return nil
}

func check(n *Node, path string) error {
	seen := map[string]bool{}
	for _, c := range n.Children {
		p := path + "/" + c.Name
		switch {
		case c.Name == "" || c.Help == "":
			return fmt.Errorf("schema: %s: name and help are mandatory", p)
		case seen[c.Name]:
			return fmt.Errorf("schema: %s: duplicate", p)
		case c.Name == "name":
			return fmt.Errorf("schema: %s: reserved for list keys in JSON", p)
		case c.Kind != Container && c.Kind != Flag && c.Type == nil:
			return fmt.Errorf("schema: %s: missing type", p)
		}
		seen[c.Name] = true
		if err := check(c, p); err != nil {
			return err
		}
	}
	return nil
}
