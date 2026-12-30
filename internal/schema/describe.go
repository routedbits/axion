package schema

import "slices"

// Description explains a statement to a human.
type Description struct {
	// Paths are the places with this statement, without the names of entries.
	Paths    [][]string  `json:"paths"`
	Help     string      `json:"help"`
	Kind     string      `json:"kind"`
	Value    string      `json:"value,omitempty"` // what may be given
	Values   []string    `json:"values,omitempty"`
	Required bool        `json:"required,omitempty"`
	Children []Statement `json:"children,omitempty"`
}

// Statement is a line in the description of its parent.
type Statement struct {
	Name     string `json:"name"`
	Help     string `json:"help"`
	Value    string `json:"value,omitempty"`
	Required bool   `json:"required,omitempty"`
}

var kindNames = map[Kind]string{Container: "section", List: "list", Leaf: "value", LeafList: "values", Flag: "flag"}

// Describe finds statements. The path may start at the top or anywhere below,
// so that the name of a statement is enough. Names of list entries in the path
// are skipped. Statements that mean the same in several places are combined.
func Describe(root *Node, path []string) []Description {
	var out []Description
	add := func(at []string, n *Node) {
		d := describe(n)
		for i := range out {
			if out[i].Help == d.Help && out[i].Value == d.Value && slices.Equal(out[i].Children, d.Children) {
				out[i].Paths = append(out[i].Paths, at)
				return
			}
		}
		d.Paths = [][]string{at}
		out = append(out, d)
	}
	if len(path) == 0 {
		return nil
	}
	if n, at := follow(root, path, nil); n != nil {
		add(at, n)
		return out
	}
	var walk func(n *Node, at []string)
	walk = func(n *Node, at []string) {
		for _, c := range n.Children {
			below := append(slices.Clone(at), c.Name)
			if found, at := follow(n, path, at); found != nil && c.Name == path[0] {
				add(at, found)
			}
			walk(c, below)
		}
	}
	walk(root, nil)
	return out
}

func follow(n *Node, path, at []string) (*Node, []string) {
	at = slices.Clone(at)
	for len(path) > 0 {
		c := n.Child(path[0])
		switch {
		case c != nil:
			at = append(at, c.Name)
			n = c
		case n.Kind == List && len(path) > 1 && n.Child(path[1]) != nil: // the name of an entry
		case n.Kind != Container && n.Kind != Flag && len(path) == 1: // a value or the name of an entry
		default:
			return nil, nil
		}
		path = path[1:]
	}
	return n, at
}

func value(n *Node) (hint string, values []string) {
	if n.Type == nil {
		return "", nil
	}
	if e, ok := n.Type.(Enumerated); ok {
		values = e.Values()
	}
	return n.Type.Hint(), values
}

func describe(n *Node) Description {
	d := Description{Help: n.Help, Kind: kindNames[n.Kind], Required: n.Required}
	d.Value, d.Values = value(n)
	for _, c := range n.Children {
		v, _ := value(c)
		d.Children = append(d.Children, Statement{c.Name, c.Help, v, c.Required})
	}
	return d
}
