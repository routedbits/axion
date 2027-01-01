package interfaces

import (
	"fmt"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/schema"
)

// validateMembers checks bundles and bridges, and what refers to their members.
func validateMembers(c *config.Node) []error {
	owner := map[string]string{}
	errs := append(validateBundles(c, owner), validateBridges(c, owner)...)
	return append(errs, checkReferences(c, owner)...)
}

// checkReferences refuses statements about members: their packets arrive on the bundle or
// bridge, so a filter would silently do nothing. What only cards can have, such as a neighbor
// at the other end of the cable, stays possible.
func checkReferences(c *config.Node, owner map[string]string) (errs []error) {
	var walk func(n *config.Node, path string)
	walk = func(n *config.Node, path string) {
		for _, x := range n.Children {
			here := path + " " + x.Schema.Name
			if p, ok := x.Schema.Type.(schema.Pointer); ok {
				values := x.Values
				if x.Key != "" {
					values = []string{x.Key}
				}
				for _, v := range values {
					t := p.Target(v)
					if len(t) < 2 || t[0] != "interfaces" {
						continue
					}
					name := t[1]
					if len(t) == 4 && owner[name] == "" {
						name += "." + t[3]
					}
					if owner[name] == "" {
						continue
					}
					if _, err := x.Schema.Type.Parse(p.Retarget(v, Path(owner[name]))); err != nil {
						continue // only for cards
					}
					errs = append(errs, fmt.Errorf("%s %s: %s is a member of %s, which has to be used instead", here[1:], v, name, owner[name]))
				}
			}
			if x.Key != "" {
				here += " " + x.Key
			}
			walk(x, here)
		}
	}
	walk(c, "")
	return errs
}
