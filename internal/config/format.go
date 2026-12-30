package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/jvoss/axion/internal/schema"
)

// Options control how a configuration is written.
type Options struct {
	HideSecrets bool
}

const hidden = "SECRET-DATA"

// Text writes the contents of a node in the hierarchical, Junos-like format.
func Text(n *Node, o Options) string {
	var b strings.Builder
	if isValue(n.Schema) {
		writeText(&b, n, "", "", o)
	} else {
		writeChildren(&b, n.Children, "", "", o)
	}
	return b.String()
}

// TextAt is Text for the part of a configuration named by path, which may also
// be a list without key.
func TextAt(root *Node, path []string, o Options) (string, error) {
	if len(path) > 0 {
		if parent, err := root.Lookup(path[:len(path)-1]); err == nil {
			s := parent.Schema.Child(path[len(path)-1])
			if s != nil && s.Kind == schema.List {
				var b strings.Builder
				for _, e := range parent.Entries(s.Name) {
					writeEntry(&b, e, "", "", !s.Grouped, o)
				}
				return b.String(), nil
			}
		}
	}
	n, err := root.Lookup(path)
	if err != nil {
		return "", err
	}
	return Text(n, o), nil
}

func isValue(s *schema.Node) bool {
	return s.Kind == schema.Leaf || s.Kind == schema.LeafList || s.Kind == schema.Flag
}

// writeChildren writes statements. mark ("+", "-") is put in the first column.
func writeChildren(b *strings.Builder, nodes []*Node, mark, indent string, o Options) {
	for i := 0; i < len(nodes); i++ {
		n := nodes[i]
		if n.Schema.Kind != schema.List || !n.Schema.Grouped {
			writeText(b, n, mark, indent, o)
			continue
		}
		fmt.Fprintf(b, "%s%s%s {\n", mark, indent, n.Schema.Name)
		for ; i < len(nodes) && nodes[i].Schema == n.Schema; i++ {
			writeEntry(b, nodes[i], mark, indent+"    ", false, o)
		}
		i--
		fmt.Fprintf(b, "%s%s}\n", mark, indent)
	}
}

func writeText(b *strings.Builder, n *Node, mark, indent string, o Options) {
	switch n.Schema.Kind {
	case schema.List:
		writeEntry(b, n, mark, indent, true, o)
	case schema.Container:
		writeBlock(b, n, mark, indent, n.Schema.Name, o)
	default:
		fmt.Fprintf(b, "%s%s%s;\n", mark, indent, valueText(n, o))
	}
}

func writeEntry(b *strings.Builder, n *Node, mark, indent string, withName bool, o Options) {
	head := quote(n.Key)
	if withName {
		head = n.Schema.Name + " " + head
	}
	if len(n.Children) == 0 {
		fmt.Fprintf(b, "%s%s%s;\n", mark, indent, head)
		return
	}
	writeBlock(b, n, mark, indent, head, o)
}

func writeBlock(b *strings.Builder, n *Node, mark, indent, head string, o Options) {
	fmt.Fprintf(b, "%s%s%s {\n", mark, indent, head)
	writeChildren(b, n.Children, mark, indent+"    ", o)
	fmt.Fprintf(b, "%s%s}\n", mark, indent)
}

func valueText(n *Node, o Options) string {
	vals := quoted(n, o)
	switch {
	case n.Schema.Kind == schema.Flag:
		return n.Schema.Name
	case len(vals) == 1:
		return n.Schema.Name + " " + vals[0]
	default:
		return n.Schema.Name + " [ " + strings.Join(vals, " ") + " ]"
	}
}

func quoted(n *Node, o Options) []string {
	out := make([]string, len(n.Values))
	for i, v := range n.Values {
		if n.Schema.Secret && o.HideSecrets {
			v = hidden
		}
		out[i] = quote(v)
	}
	return out
}

func quote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n\"\\{}[];#") && !strings.Contains(s, "/*") {
		return s
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

// SetCommands writes a configuration as a list of "set" commands.
func SetCommands(n *Node, o Options) string {
	var b strings.Builder
	writeSet(&b, n, "set", o)
	return b.String()
}

func writeSet(b *strings.Builder, n *Node, prefix string, o Options) {
	for _, c := range n.Children {
		p := prefix + " " + c.Schema.Name
		switch c.Schema.Kind {
		case schema.List:
			p += " " + quote(c.Key)
			if len(c.Children) == 0 {
				b.WriteString(p + "\n")
			}
			writeSet(b, c, p, o)
		case schema.Container:
			writeSet(b, c, p, o)
		case schema.Flag:
			b.WriteString(p + "\n")
		default:
			for _, v := range quoted(c, o) {
				b.WriteString(p + " " + v + "\n")
			}
		}
	}
}

// JSON encodes a node. Lists become arrays of objects whose key is "name", so
// order survives; numbers stay strings, as typed by the user.
func JSON(n *Node, o Options) []byte {
	var b bytes.Buffer
	writeJSON(&b, n, o)
	return b.Bytes()
}

func jsonString(s string) string {
	// Marshalling a string cannot fail.
	out, _ := json.Marshal(s)
	return string(out)
}

func writeJSON(b *bytes.Buffer, n *Node, o Options) {
	switch n.Schema.Kind {
	case schema.Flag:
		b.WriteString("true")
		return
	case schema.Leaf, schema.LeafList:
		vals := make([]string, len(n.Values))
		for i, v := range n.Values {
			if n.Schema.Secret && o.HideSecrets {
				v = hidden
			}
			vals[i] = jsonString(v)
		}
		if n.Schema.Kind == schema.Leaf {
			b.WriteString(vals[0])
		} else {
			b.WriteString("[" + strings.Join(vals, ",") + "]")
		}
		return
	}
	b.WriteByte('{')
	sep := ""
	if n.Schema.Kind == schema.List {
		b.WriteString(`"name":` + jsonString(n.Key))
		sep = ","
	}
	for i := 0; i < len(n.Children); i++ {
		c := n.Children[i]
		b.WriteString(sep + jsonString(c.Schema.Name) + ":")
		sep = ","
		if c.Schema.Kind != schema.List {
			writeJSON(b, c, o)
			continue
		}
		b.WriteByte('[')
		writeJSON(b, c, o)
		for i+1 < len(n.Children) && n.Children[i+1].Schema == c.Schema {
			i++
			b.WriteByte(',')
			writeJSON(b, n.Children[i], o)
		}
		b.WriteByte(']')
	}
	b.WriteByte('}')
}

// Diff describes the change from old to new, or returns "" if there is none.
func Diff(old, new *Node, o Options) string {
	var b strings.Builder
	diff(&b, old, new, nil, o)
	return b.String()
}

func diff(b *strings.Builder, old, new *Node, path []string, o Options) {
	var hunk strings.Builder
	type pair struct{ old, new *Node }
	var deeper []pair
	var removed, added []*Node

	for _, c := range old.Children {
		if new.find(c.Schema.Name, c.Key) == nil {
			removed = append(removed, c)
		}
	}
	writeChildren(&hunk, removed, "-", "  ", o)
	for _, c := range new.Children {
		was := old.find(c.Schema.Name, c.Key)
		switch {
		case was == nil:
			added = append(added, c)
		case !isValue(c.Schema):
			deeper = append(deeper, pair{was, c})
		case !slices.Equal(was.Values, c.Values):
			writeText(&hunk, was, "-", "  ", o)
			writeText(&hunk, c, "+", "  ", o)
		}
	}
	writeChildren(&hunk, added, "+", "  ", o)
	for _, c := range moved(old, new) {
		fmt.Fprintf(&hunk, "!  %s %s { ... }\n", c.Schema.Name, quote(c.Key))
	}
	if hunk.Len() > 0 {
		b.WriteString("[" + strings.Join(append([]string{"edit"}, path...), " ") + "]\n" + hunk.String())
	}
	for _, p := range deeper {
		sub := append(slices.Clone(path), p.new.Schema.Name)
		if p.new.Schema.Kind == schema.List {
			sub = append(sub, quote(p.new.Key))
		}
		diff(b, p.old, p.new, sub, o)
	}
}

// moved lists entries whose position among the surviving siblings changed.
func moved(old, new *Node) []*Node {
	common := func(a, b *Node) (out []*Node) {
		for _, c := range a.Children {
			if c.Schema.Kind == schema.List && b.find(c.Schema.Name, c.Key) != nil {
				out = append(out, c)
			}
		}
		return out
	}
	was, now := common(old, new), common(new, old)
	var out []*Node
	for i, c := range now {
		if was[i].Key != c.Key || was[i].Schema.Name != c.Schema.Name {
			out = append(out, c)
		}
	}
	return out
}
