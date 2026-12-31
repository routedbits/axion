package bird

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// BGP selects the routes of all BGP neighbors.
const BGP = "bgp"

// longestFilter leaves room for the rest of a command: BIRD hangs up if a line has more
// than 1 KiB.
const longestFilter = 600

// Filters tells whether the query only wants some routes from BGP.
func (q RouteQuery) Filters() bool {
	return q.OriginAS+q.NeighborAS+q.ThroughAS+q.ASPath+q.PathLength+q.Community+q.RPKI != "" || q.Protocol != ""
}

// where translates the filters of a query into an expression of BIRD, which is empty
// without any. Nothing of the input gets there as it is.
func (q RouteQuery) where(v4 bool) (string, error) {
	var all []string
	for _, x := range []struct{ name, value, format string }{
		{"origin-as", q.OriginAS, "bgp_path.last = %d"},
		{"neighbor-as", q.NeighborAS, "bgp_path.first = %d"},
		{"through-as", q.ThroughAS, "bgp_path ~ [= * %d * =]"},
	} {
		if x.value == "" {
			continue
		}
		n, err := strconv.ParseUint(x.value, 10, 32)
		if err != nil || n == 0 {
			return "", queryError("%s: %q is not the number of an AS", x.name, x.value)
		}
		all = append(all, fmt.Sprintf(x.format, n))
	}
	if q.ASPath != "" {
		m, err := pathMasks(q.ASPath)
		if err != nil {
			return "", queryError("as-path %q: %s", q.ASPath, err)
		}
		for i := range m {
			m[i] = "bgp_path ~ [= " + m[i] + " =]"
		}
		all = append(all, "("+strings.Join(m, " || ")+")")
	}
	if q.PathLength != "" {
		lo, hi, isRange := strings.Cut(q.PathLength, "-")
		if !isRange {
			hi = lo
		}
		l, err1 := strconv.ParseUint(lo, 10, 16)
		h, err2 := strconv.ParseUint(hi, 10, 16)
		if err1 != nil || err2 != nil || h < l {
			return "", queryError("as-path-length: %q is not a number or range", q.PathLength)
		}
		all = append(all, fmt.Sprintf("bgp_path.len >= %d && bgp_path.len <= %d", l, h))
	}
	if q.Community != "" {
		c, err := ParseCommunity(q.Community)
		if err != nil {
			return "", queryError("community: %s", err)
		}
		s := CommunitySets([]string{c})[0]
		all = append(all, s.Attribute+" ~ "+s.Set())
	}
	switch q.RPKI {
	case "":
	case "valid", "invalid", "unknown":
		table := map[bool]string{true: "rpki4", false: "rpki6"}[v4]
		all = append(all, "roa_check("+table+", net, bgp_path.last) = ROA_"+strings.ToUpper(q.RPKI))
	default:
		return "", queryError("rpki: %q is not valid, invalid or unknown", q.RPKI)
	}
	switch q.Protocol {
	case "", BGP:
	default:
		return "", queryError("protocol: %q is not %s", q.Protocol, BGP)
	}
	if len(all) == 0 && q.Protocol == "" {
		return "", nil
	}
	where := strings.Join(append([]string{"defined(bgp_path)"}, all...), " && ") // others are not from BGP
	if len(where) > longestFilter {
		return "", queryError("the filters are too long")
	}
	return where, nil
}

// validates makes sure that there is something to validate with.
func (d Daemon) validates(ctx context.Context) error {
	err := d.command(ctx, "show symbols rpki4", func(line) bool { return true })
	if e := (*Error)(nil); errors.As(err, &e) {
		return queryError("rpki needs a server in routing-options rpki")
	}
	return err
}

var (
	pathItem = regexp.MustCompile(`^(\.|[0-9]+|\[[0-9 ,-]+\]|\([0-9|]+\))([*+?]?)`)
	pathGaps = regexp.MustCompile(`^[ _]+`)
)

// pathMasks translates a regular expression for AS paths, whose smallest unit is a whole
// AS and not a digit, into path masks of BIRD. One of them has to match.
func pathMasks(s string) ([]string, error) {
	var masks []string
	for _, alternative := range alternatives(s) {
		m, err := pathMask(alternative)
		if err != nil {
			return nil, err
		}
		masks = append(masks, m)
	}
	return masks, nil
}

// alternatives splits an expression at each | outside of parentheses.
func alternatives(s string) []string {
	depth, start := 0, 0
	var out []string
	for i, c := range s {
		switch {
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == '|' && depth == 0:
			out, start = append(out, s[start:i]), i+1
		}
	}
	return append(out, s[start:])
}

func pathMask(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("an alternative is empty; ^$ is the empty path")
	}
	s, begins := strings.CutPrefix(s, "^")
	s, ends := strings.CutSuffix(s, "$")
	var out []string
	if !begins {
		out = append(out, "*")
	}
	for apart := true; s != ""; {
		if gap := pathGaps.FindString(s); gap != "" {
			s, apart = s[len(gap):], true
			continue
		}
		m := pathItem.FindStringSubmatch(s)
		if m == nil {
			return "", fmt.Errorf("%q is not understood; it can have numbers, . for any AS, [1-9], (1|2), *, +, ^ and $", s)
		}
		if !apart {
			return "", fmt.Errorf("a space is missing before %q; each number is a whole AS", s)
		}
		s, apart = s[len(m[0]):], false
		item, err := pathSet(m[1])
		if err != nil {
			return "", err
		}
		switch {
		case m[2] == "":
			out = append(out, item)
		case m[2] == "+":
			out = append(out, item, "+")
		case m[2] == "*" && m[1] == ".":
			out = append(out, "*")
		default:
			return "", fmt.Errorf("%s: %s is only possible as .*", m[0], m[2])
		}
	}
	if !ends {
		out = append(out, "*")
	}
	return strings.Join(out, " "), nil
}

// pathSet translates what stands for one AS.
func pathSet(s string) (string, error) {
	if s == "." {
		return "?", nil
	}
	if strings.HasPrefix(s, "(|") || strings.HasSuffix(s, "|)") || strings.Contains(s, "||") {
		return "", fmt.Errorf("%s has an empty alternative", s)
	}
	var set []string
	for _, x := range strings.FieldsFunc(strings.Trim(s, "[]()"), func(r rune) bool { return strings.ContainsRune(" ,|", r) }) {
		lo, hi, isRange := strings.Cut(x, "-")
		if !isRange {
			hi = lo
		}
		l, err1 := strconv.ParseUint(lo, 10, 32)
		h, err2 := strconv.ParseUint(hi, 10, 32)
		if err1 != nil || err2 != nil || h < l {
			return "", fmt.Errorf("%q is not the number of an AS or a range", x)
		}
		if l == h {
			set = append(set, strconv.FormatUint(l, 10))
		} else {
			set = append(set, fmt.Sprintf("%d..%d", l, h))
		}
	}
	if len(set) == 0 {
		return "", fmt.Errorf("%s is empty", s)
	}
	return "[" + strings.Join(set, ", ") + "]", nil
}
