package bird

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// namedCommunities can be used instead of their numbers.
var namedCommunities = map[string]string{
	"no-export": "65535:65281", "no-advertise": "65535:65282", "graceful-shutdown": "65535:0", "blackhole": "65535:666",
}

// ParseCommunity accepts all three kinds. Extended ones begin with their type.
func ParseCommunity(s string) (string, error) {
	if v := namedCommunities[s]; v != "" {
		return v, nil
	}
	parts := strings.Split(s, ":")
	if isExtended(s) {
		return parseExtended(s, parts)
	}
	bits := map[int]int{2: 16, 3: 32}[len(parts)]
	for i, p := range parts {
		if p == "*" && i > 0 {
			continue
		}
		n, err := strconv.ParseUint(p, 10, max(bits, 1))
		if err != nil || bits == 0 {
			return "", fmt.Errorf("%q is not a community (16:16 bit), large community (32:32:32 bit) or extended community (rt:<as>:<value>, ro:<as>:<value>)", s)
		}
		if i > 1 && parts[i-1] == "*" {
			return "", fmt.Errorf("%q: after a *, only another * can follow", s)
		}
		parts[i] = strconv.FormatUint(n, 10)
	}
	return strings.Join(parts, ":"), nil
}

// isExtended tells whether a community is a route target or route origin.
func isExtended(s string) bool {
	return strings.HasPrefix(s, "rt:") || strings.HasPrefix(s, "ro:")
}

// parseExtended accepts a type, an AS or IPv4 address, and a value. Six bytes hold
// the last two, so there is less room for the value after a large AS number.
func parseExtended(s string, parts []string) (string, error) {
	if len(parts) != 3 {
		return "", fmt.Errorf("%q is not an extended community such as %s:65000:100", s, parts[0])
	}
	bits := 16
	if a, err := netip.ParseAddr(parts[1]); err == nil && a.Is4() {
		parts[1] = a.String()
	} else {
		as, err := strconv.ParseUint(parts[1], 10, 32)
		if err != nil {
			return "", fmt.Errorf("%q: %q is neither the number of an AS nor an IPv4 address", s, parts[1])
		}
		if as < 1<<16 {
			bits = 32
		}
		parts[1] = strconv.FormatUint(as, 10)
	}
	if parts[2] != "*" {
		n, err := strconv.ParseUint(parts[2], 10, bits)
		if err != nil {
			return "", fmt.Errorf("%q: the value after %s must be * or a number up to %d", s, parts[1], uint64(1)<<bits-1)
		}
		parts[2] = strconv.FormatUint(n, 10)
	}
	return strings.Join(parts, ":"), nil
}

// CommunitySet holds communities of one kind.
type CommunitySet struct {
	Attribute string // of BIRD
	Values    []string
}

// Set is for matching and deleting.
func (s CommunitySet) Set() string {
	items := make([]string, len(s.Values))
	for i, v := range s.Values {
		items[i] = v
		// BIRD takes an address in a set only as an expression, and then no "*".
		if strings.Contains(v, ".") {
			items[i] = "(" + v + ")"
			if start, wild := strings.CutSuffix(v, "*)"); wild {
				items[i] = "(" + start + "0))..(" + start + "65535))"
			}
		}
	}
	return "[ " + strings.Join(items, ", ") + " ]"
}

// CommunitySets sorts communities by their kind.
func CommunitySets(members []string) []CommunitySet {
	std := CommunitySet{Attribute: "bgp_community"}
	large := CommunitySet{Attribute: "bgp_large_community"}
	extended := CommunitySet{Attribute: "bgp_ext_community"}
	for _, m := range members {
		v := "(" + strings.ReplaceAll(m, ":", ",") + ")"
		switch {
		case isExtended(m):
			extended.Values = append(extended.Values, v)
		case strings.Count(m, ":") == 2:
			large.Values = append(large.Values, v)
		default:
			std.Values = append(std.Values, v)
		}
	}
	return slices.DeleteFunc([]CommunitySet{std, large, extended}, func(s CommunitySet) bool { return len(s.Values) == 0 })
}
