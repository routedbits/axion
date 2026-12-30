// Package prefixlist defines named prefix lists, which routing policy and
// firewall share.
package prefixlist

import (
	"net/netip"
	"slices"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/schema"
)

// Ref is where a schema node refers to when its values name prefix lists.
var Ref = []string{"policy-options", "prefix-list"}

// Schema returns the configuration nodes.
func Schema() []*schema.Node {
	return []*schema.Node{{
		Name: "policy-options", Help: "Routing policy", Children: []*schema.Node{{
			Name: "prefix-list", Help: "Named list of prefixes", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
				{Name: "prefix", Help: "Member prefixes", Kind: schema.LeafList, Type: schema.Prefix},
			},
		}},
	}}
}

// Lookup returns the members of the named lists.
func Lookup(root *config.Node, names []string) []netip.Prefix {
	var out []netip.Prefix
	for _, n := range names {
		out = append(out, Parse(root.Get("policy-options").Entry("prefix-list", n).Strs("prefix"))...)
	}
	return out
}

// Parse converts validated prefixes.
func Parse(in []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range in {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// Family returns the prefixes of one address family, sorted and without
// members that another one covers.
func Family(in []netip.Prefix, v4 bool) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range in {
		if p.Addr().Is4() == v4 {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	// A covering prefix sorts before everything it covers.
	kept := out[:0]
	for _, p := range out {
		if len(kept) == 0 || !kept[len(kept)-1].Overlaps(p) {
			kept = append(kept, p)
		}
	}
	return kept
}
