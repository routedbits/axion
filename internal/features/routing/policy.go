package routing

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/prefixlist"
	"github.com/routedbits/axion/internal/schema"
)

// Routing policy. The language is described in docs/policy.md. A policy may
// use variables, whose values are only known where the policy is used. So each
// use is compiled on its own: variables are replaced, the results are checked
// against the real types, and a BIRD function is written. Uses that come out
// the same share a function.

var (
	variable  = regexp.MustCompile(`\$[a-z][a-z0-9-]*`)
	template  = regexp.MustCompile(`^[A-Za-z0-9_.:/+*$-]+$`)
	callForm  = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_.-]*)(?:\((.*)\))?$`)
	varName   = schema.Match("<variable>", `[a-z][a-z0-9-]{0,62}`)
	varValue  = schema.Match("<value>", `[A-Za-z0-9_.:/+*-]{1,255}`)
	builtins  = []string{"local-as", "peer-as", "peer-address"}
	signed    = schema.Match("<[+|-]number>", `[+-]?[0-9]{1,10}`)
	wellKnown = map[string]string{
		"no-export": "65535:65281", "no-advertise": "65535:65282", "graceful-shutdown": "65535:0", "blackhole": "65535:666",
	}
)

// param accepts values of a type, and variables standing for them.
type param struct{ schema.Type }

func (p param) Parse(s string) (string, error) {
	if !strings.Contains(s, "$") {
		return p.Type.Parse(s)
	}
	if !template.MatchString(s) || strings.Contains(variable.ReplaceAllString(s, ""), "$") {
		return "", fmt.Errorf("%q is not a valid use of a variable", s)
	}
	return s, nil
}

// Values implements schema.Enumerated.
func (p param) Values() []string {
	if e, ok := p.Type.(schema.Enumerated); ok {
		return e.Values()
	}
	return []string{p.Hint()}
}

// call is the use of a policy: NAME or NAME(variable=value,...).
type call struct {
	policy string
	args   [][2]string
}

func parseCall(s string) (c call, err error) {
	m := callForm.FindStringSubmatch(strings.Join(strings.Fields(s), ""))
	if m == nil {
		return c, fmt.Errorf("%q is not of the form NAME or NAME(variable=value,...)", s)
	}
	c.policy = m[1]
	if m[2] == "" {
		return c, nil
	}
	for _, a := range strings.Split(m[2], ",") {
		name, val, _ := strings.Cut(a, "=")
		if name, err = varName.Parse(name); err != nil {
			return c, err
		}
		if val, err = (param{varValue}).Parse(val); err != nil {
			return c, err
		}
		if slices.ContainsFunc(c.args, func(x [2]string) bool { return x[0] == name }) {
			return c, fmt.Errorf("argument %s is given twice", name)
		}
		c.args = append(c.args, [2]string{name, val})
	}
	return c, nil
}

func (c call) String() string {
	if len(c.args) == 0 {
		return c.policy
	}
	args := make([]string, len(c.args))
	for i, a := range c.args {
		args[i] = a[0] + "=" + a[1]
	}
	return c.policy + "(" + strings.Join(args, ",") + ")"
}

var callType = schema.Func("<policy[(variable=value,...)]>", func(s string) (string, error) {
	c, err := parseCall(s)
	return c.String(), err
})

// calls is a list of policies to run.
func calls(name, help string) *schema.Node {
	n := ref(leafList(name, help, callType), "policy-options", "policy-statement")
	n.RefName = func(v string) string { c, _ := parseCall(v); return c.policy }
	return n
}

// parseCommunity accepts all three kinds. Extended ones begin with their type.
func parseCommunity(s string) (string, error) {
	if v := wellKnown[s]; v != "" {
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

// parsePath accepts a pattern of AS numbers, ranges and wildcards.
func parsePath(s string) (string, error) {
	words := strings.Fields(s)
	for _, w := range words {
		if w == "*" || w == "?" || w == "+" {
			continue
		}
		lo, hi, isRange := strings.Cut(w, "..")
		if !isRange {
			hi = lo
		}
		l, err1 := strconv.ParseUint(lo, 10, 32)
		h, err2 := strconv.ParseUint(hi, 10, 32)
		if err1 != nil || err2 != nil || h < l {
			return "", fmt.Errorf("%q in an AS path is not a number, a range (1..9), * (any), + (at least one) or ? (exactly one)", w)
		}
	}
	return strings.Join(words, " "), nil
}

// numberRange accepts N or N-M.
var numberRange = schema.Func("<number[-number]>", func(s string) (string, error) {
	lo, hi, isRange := strings.Cut(s, "-")
	if !isRange {
		hi = lo
	}
	l, err1 := strconv.ParseUint(lo, 10, 32)
	h, err2 := strconv.ParseUint(hi, 10, 32)
	if err1 != nil || err2 != nil || h < l {
		return "", fmt.Errorf("%q is not a number or range", s)
	}
	return s, nil
})

func policyNodes() []*schema.Node {
	pRef := func(n *schema.Node, path ...string) *schema.Node {
		n.Type = param{n.Type}
		n.Ref = path
		n.RefName = func(v string) string {
			if strings.Contains(v, "$") {
				return ""
			}
			return v
		}
		return n
	}
	communities := func(name, help string) *schema.Node {
		return pRef(leafList(name, help, schema.Name), "policy-options", "community")
	}
	match := func() []*schema.Node {
		return []*schema.Node{
			leafList("protocol", "Origin of the route", param{schema.Enum("bgp", "static", "direct")}),
			leaf("family", "Address family", param{schema.Enum("inet", "inet6")}),
			pRef(leafList("prefix-list", "Exact match with a member of a prefix list", schema.Name), prefixlist.Ref...),
			list("route-filter", "Match a range of prefixes", param{schema.Prefix},
				leaf("match", "exact (default), orlonger or longer", param{schema.Enum("exact", "orlonger", "longer")}),
				leaf("upto", "Prefix itself and longer ones up to this length", param{schema.Uint(0, 128)})),
			communities("community", "A member of a named community is present"),
			pRef(leafList("as-path", "A pattern of a named AS path matches", schema.Name), "policy-options", "as-path"),
			leafList("neighbor-as", "First AS in the path", param{asn}),
			leafList("origin-as", "Last AS in the path", param{asn}),
			leafList("rpki", "Result of origin validation", param{schema.Enum("valid", "invalid", "unknown")}),
			leaf("as-path-length", "Number of AS hops", param{numberRange}),
			leafList("next-hop", "BGP next hop", param{schema.Prefix}),
			leaf("local-preference", "Local preference", param{numberRange}),
			leaf("metric", "MED", param{numberRange}),
		}
	}
	return []*schema.Node{
		list("community", "Named set of communities", schema.Name,
			leafList("members", "Standard (as:value), large (as:value:value) or extended communities (rt:as:value, ro:as:value), * at the end matches any value", schema.Func("<[type:]as:value[:value]>", parseCommunity))),
		list("as-path", "Named set of AS path patterns", schema.Name,
			leafList("path", `Pattern such as "65001 * 65002"`, schema.Func("<pattern>", parsePath))),
		list("variable", "Variable that all policies can use as $name", varName,
			&schema.Node{Name: "value", Help: "Value", Kind: schema.Leaf, Type: varValue, Required: true}),
		list("policy-statement", "Ordered list of terms", schema.Name,
			leaf("description", "Free text", schema.Text),
			list("parameter", "Variable set by the user of the policy", varName,
				leaf("description", "Free text", schema.Text),
				leaf("default", "Value if none is given", varValue)),
			list("term", "Rule", schema.Name,
				box("from", "Conditions, all of which must match", match()...),
				box("except", "Conditions, none of which may match", match()...),
				box("then", "Actions; without accept or reject the next term is tried",
					leaf("local-preference", "Set the local preference, or change it by +n or -n", param{signed}),
					leaf("metric", "Set the MED, or change it by +n or -n", param{signed}),
					leaf("next-hop", "Set the BGP next hop", param{schema.Address}),
					leaf("as-path-prepend", "Prepend the own AS this many times", param{schema.Uint(1, 20)}),
					box("community", "Change communities",
						communities("set", "Replace all standard and large communities; extended ones stay unless deleted"),
						communities("add", "Add communities"),
						communities("delete", "Remove communities")),
					calls("apply", "Run other policies, which may accept or reject"),
					flag("accept", "Accept the route"),
					flag("reject", "Reject the route")))),
	}
}

type failFunc func(format string, a ...any)

func (f failFunc) at(where string) failFunc {
	return func(format string, a ...any) { f("%s: "+format, append([]any{where}, a...)...) }
}

// validatePolicies checks definitions, whether they are used or not.
func validatePolicies(root *config.Node, fail failFunc) {
	po := root.Get("policy-options")
	for _, x := range [][2]string{{"community", "members"}, {"as-path", "path"}} {
		for _, n := range po.Entries(x[0]) {
			if len(n.Strs(x[1])) == 0 {
				fail("policy-options %s %s: has no %s", x[0], n.Key, x[1])
			}
		}
	}
	for _, v := range po.Entries("variable") {
		if slices.Contains(builtins, v.Key) {
			fail("policy-options variable %s: this name is predefined", v.Key)
		}
	}
	for _, p := range po.Entries("policy-statement") {
		fail := fail.at("policy-options policy-statement " + p.Key)
		env := globals(root)
		for _, n := range builtins {
			env[n] = ""
		}
		env[checking] = ""
		for _, v := range p.Entries("parameter") {
			if slices.Contains(builtins, v.Key) {
				fail("parameter %s: this name is predefined", v.Key)
			}
			env[v.Key] = v.Str("default")
		}
		newCompiler(root).terms(p, env, fail)
	}
}

// checking is in the environment while a definition is checked on its own, when
// the values of the predefined variables are not known. No variable has this
// name.
const checking = " "

func globals(root *config.Node) map[string]string {
	env := map[string]string{}
	for _, v := range root.Get("policy-options").Entries("variable") {
		env[v.Key] = v.Str("value")
	}
	return env
}

// compiler turns uses of policies into BIRD functions.
type compiler struct {
	root   *config.Node
	out    writer
	byBody map[string]string // function names
	count  map[string]int    // functions per policy
	stack  []string          // policies being compiled
}

func newCompiler(root *config.Node) *compiler {
	return &compiler{root: root, byBody: map[string]string{}, count: map[string]int{}}
}

// chain runs policies in order. A route that none of them decides on is
// rejected. Without policies nothing is exchanged with external neighbors
// (RFC 8212).
func (c *compiler) chain(s session, dir, internalDefault string, env map[string]string) string {
	policies := s.strs(dir)
	if len(policies) == 0 {
		if s.internal() {
			return internalDefault
		}
		return "none"
	}
	out := "filter { "
	if dir == "export" && slices.ContainsFunc(interfaces.List(c.root), func(i interfaces.Interface) bool {
		return slices.ContainsFunc(i.Entries("family"), learned)
	}) {
		// The way to the provider is nothing to tell others about, not even
		// for a policy that accepts everything.
		out += "if source = RTS_INHERIT then reject; "
	}
	if dir == "export" && s.has("remove-private-as") {
		out += "bgp_path.delete([ 64512..65534, 4200000000..4294967294 ]); " // RFC 6996
	}
	for _, p := range policies {
		out += c.compile(p, env, func(string, ...any) {}) + "(); " // validated before
	}
	return out + "reject; }"
}

// checksRPKI tells whether code depends on the data of RPKI servers, itself or
// in a policy that it calls.
func (c *compiler) checksRPKI(code string) bool {
	if strings.Contains(code, "roa_check(") {
		return true
	}
	for body, name := range c.byBody {
		if strings.Contains(code, name+"();") && c.checksRPKI(body) {
			return true
		}
	}
	return false
}

// compile returns the name of the function for a call. env holds the variables
// of the caller; of these, a policy sees only the predefined ones.
func (c *compiler) compile(use string, caller map[string]string, fail failFunc) string {
	u, _ := parseCall(use) // checked by the type
	p := c.root.Get("policy-options").Entry("policy-statement", u.policy)
	if p == nil {
		return "" // reported as a dangling reference
	}
	if slices.Contains(c.stack, u.policy) {
		fail("policies apply each other in a circle: %s", strings.Join(append(c.stack, u.policy), " -> "))
		return ""
	}
	c.stack = append(c.stack, u.policy)
	defer func() { c.stack = c.stack[:len(c.stack)-1] }()

	env := globals(c.root)
	for _, n := range builtins {
		env[n] = caller[n]
	}
	given := map[string]string{}
	for _, a := range u.args {
		if p.Entry("parameter", a[0]) == nil {
			fail("policy %s has no parameter %s", u.policy, a[0])
		}
		given[a[0]], _ = expand(a[1], caller, fail)
	}
	for _, v := range p.Entries("parameter") {
		val, ok := given[v.Key]
		if !ok {
			if val, ok = v.Str("default"), v.Has("default"); !ok {
				fail("policy %s needs a value for parameter %s", u.policy, v.Key)
			}
		}
		env[v.Key] = val
	}

	body := c.terms(p, env, fail)
	if name, ok := c.byBody[body]; ok {
		return name
	}
	c.count[u.policy]++
	name := fmt.Sprintf("%s_%d", symbol("policy_", u.policy), c.count[u.policy])
	c.byBody[body] = name
	c.out.line("function %s()\n{\n%s}", name, body)
	return name
}

// expand replaces variables. ok is false if the value of one is not known yet,
// which is normal when a policy is checked without being used.
func expand(s string, env map[string]string, fail failFunc) (out string, ok bool) {
	ok = true
	out = variable.ReplaceAllStringFunc(s, func(v string) string {
		val, declared := env[v[1:]]
		if !declared {
			fail("variable %s is not defined", v)
		}
		if val == "" {
			ok = false
			return v
		}
		return val
	})
	return out, ok
}

// instantiate copies a term with all variables replaced and checks the result.
// What cannot be known yet is left out.
func (c *compiler) instantiate(n *config.Node, env map[string]string, fail failFunc) *config.Node {
	out := *n
	out.Values, out.Children = nil, nil
	value := func(v string) (string, bool) {
		p, isParam := n.Schema.Type.(param)
		if !isParam || !strings.Contains(v, "$") {
			return v, true
		}
		x, ok := expand(v, env, fail)
		if !ok {
			return "", false
		}
		x, err := p.Type.Parse(x)
		if err != nil {
			fail("%s %s: %w", n.Schema.Name, v, err)
			return "", false
		}
		if r := n.Schema.Ref; r != nil && c.root.Get(r[0]).Entry(r[1], x) == nil {
			fail("%s %s: %s %q is not defined", n.Schema.Name, v, r[1], x)
		}
		return x, true
	}
	for _, v := range n.Values {
		if x, ok := value(v); ok {
			out.Values = append(out.Values, x)
		}
	}
	if len(n.Values) > 0 && len(out.Values) == 0 {
		return nil
	}
	if n.Schema.Kind == schema.List {
		key, ok := value(n.Key)
		if !ok {
			return nil
		}
		out.Key = key
	}
	for _, ch := range n.Children {
		if x := c.instantiate(ch, env, fail); x != nil {
			out.Children = append(out.Children, x)
		}
	}
	return &out
}

// terms writes the body of a policy. Accept and reject end the filter that
// called it; falling off the end lets the next policy decide.
func (c *compiler) terms(p *config.Node, env map[string]string, fail failFunc) string {
	w := &writer{}
	for _, raw := range p.Entries("term") {
		fail := fail.at("term " + raw.Key)
		t := c.instantiate(raw, env, fail)
		then := t.Get("then")
		if !raw.Has("then") {
			fail("has no action")
		}
		if then.Has("accept") && then.Has("reject") {
			fail("accept and reject exclude each other")
		}
		cond := c.conditions(t.Get("from"), fail)
		for _, x := range c.conditions(t.Get("except"), fail) {
			cond = append(cond, "!("+x+")")
		}
		if len(cond) == 0 {
			cond = []string{"true"}
		}
		w.line("\t# term %s", t.Key)
		w.line("\tif %s then {", strings.Join(cond, " && "))
		for _, a := range c.actions(then, env, fail) {
			w.line("\t\t%s;", a)
		}
		w.line("\t}")
	}
	return w.String()
}

// symbol turns a user-chosen name into a BIRD symbol. The mapping must be
// injective: "." and "-" are legal in names but not in symbols.
func symbol(prefix, name string) string {
	return prefix + strings.NewReplacer("_", "__", "-", "_m", ".", "_d").Replace(name)
}

var (
	sources = map[string]string{"bgp": "RTS_BGP", "static": "RTS_STATIC", "direct": "RTS_DEVICE"}
	netType = map[bool]string{true: "NET_IP4", false: "NET_IP6"}
)

func (c *compiler) conditions(from *config.Node, fail failFunc) []string {
	var out []string
	add := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	if v := from.Strs("protocol"); len(v) > 0 {
		s := make([]string, len(v))
		for i, p := range v {
			s[i] = sources[p]
		}
		add("source ~ [ %s ]", strings.Join(s, ", "))
	}
	if f := from.Str("family"); f != "" {
		add("net.type = %s", netType[f == "inet"])
	}
	if from.Has("prefix-list") || len(from.Entries("route-filter")) > 0 {
		add("%s", c.prefixCondition(from, fail))
	}
	if v := from.Strs("community"); len(v) > 0 {
		var alt []string
		for _, s := range c.communities(v) {
			alt = append(alt, s.attr+" ~ "+s.set())
		}
		add("%s", anyOf(alt))
	}
	if v := from.Strs("as-path"); len(v) > 0 {
		var alt []string
		for _, name := range v {
			for _, p := range c.root.Get("policy-options").Entry("as-path", name).Strs("path") {
				alt = append(alt, "bgp_path ~ [= "+p+" =]")
			}
		}
		add("%s", anyOf(alt))
	}
	if v := from.Strs("neighbor-as"); len(v) > 0 {
		add("bgp_path.first ~ [ %s ]", strings.Join(v, ", "))
	}
	if v := from.Strs("origin-as"); len(v) > 0 {
		add("bgp_path.last ~ [ %s ]", strings.Join(v, ", "))
	}
	if v := from.Strs("rpki"); len(v) > 0 {
		if len(c.root.Get("routing-options", "rpki").Entries("server")) == 0 {
			fail("rpki needs a server in routing-options rpki")
		}
		var alt []string
		for _, state := range v {
			for _, f := range []string{"4", "6"} {
				alt = append(alt, fmt.Sprintf("(net.type = NET_IP%s && roa_check(rpki%s, net, bgp_path.last) = ROA_%s)", f, f, strings.ToUpper(state)))
			}
		}
		add("%s", anyOf(alt))
	}
	if v := from.Strs("next-hop"); len(v) > 0 {
		var alt []string
		for _, v4 := range []bool{true, false} {
			var nets []string
			for _, p := range prefixlist.Family(prefixlist.Parse(v), v4) {
				nets = append(nets, p.String()+"+")
			}
			if len(nets) > 0 {
				alt = append(alt, fmt.Sprintf("bgp_next_hop ~ [ %s ]", strings.Join(nets, ", ")))
			}
		}
		add("defined(bgp_next_hop) && %s", anyOf(alt))
	}
	for _, x := range [][2]string{{"as-path-length", "bgp_path.len"}, {"local-preference", "bgp_local_pref"}, {"metric", "bgp_med"}} {
		if v := from.Str(x[0]); v != "" {
			lo, hi, isRange := strings.Cut(v, "-")
			if !isRange {
				hi = lo
			}
			expr := fmt.Sprintf("%s >= %s && %s <= %s", x[1], lo, x[1], hi)
			if x[0] != "as-path-length" {
				expr = fmt.Sprintf("defined(%s) && %s", x[1], expr)
			}
			add("(%s)", expr)
		}
	}
	return out
}

func anyOf(alt []string) string {
	if len(alt) == 0 {
		return "false"
	}
	return "(" + strings.Join(alt, " || ") + ")"
}

// prefixCondition matches any of the prefix lists and route filters. A BIRD
// prefix set holds a single address family.
func (c *compiler) prefixCondition(from *config.Node, fail failFunc) string {
	sets := map[bool][]string{}
	add := func(p netip.Prefix, suffix string) {
		sets[p.Addr().Is4()] = append(sets[p.Addr().Is4()], p.String()+suffix)
	}
	for _, p := range prefixlist.Lookup(c.root, from.Strs("prefix-list")) {
		add(p, "")
	}
	for _, f := range from.Entries("route-filter") {
		p := netip.MustParsePrefix(f.Key)
		lo, hi := p.Bits(), p.Bits()
		switch f.Str("match") {
		case "orlonger":
			hi = p.Addr().BitLen()
		case "longer":
			lo, hi = p.Bits()+1, p.Addr().BitLen()
			if lo > hi {
				fail("route-filter %s: nothing is longer", f.Key)
			}
		}
		if f.Has("match") && f.Has("upto") {
			fail("route-filter %s: match and upto exclude each other", f.Key)
		}
		if hi = f.Int("upto", hi); hi < p.Bits() || hi > p.Addr().BitLen() {
			fail("route-filter %s: upto must be from %d to %d", f.Key, p.Bits(), p.Addr().BitLen())
		}
		add(p, fmt.Sprintf("{%d,%d}", lo, hi))
	}
	var alt []string
	for _, v4 := range []bool{true, false} {
		if len(sets[v4]) > 0 {
			alt = append(alt, fmt.Sprintf("(net.type = %s && net ~ [ %s ])", netType[v4], strings.Join(sets[v4], ", ")))
		}
	}
	return anyOf(alt) // nothing matches if all prefix lists are empty
}

// communitySet holds communities of one kind.
type communitySet struct {
	attr   string
	values []string
}

// set is for matching and deleting.
func (s communitySet) set() string {
	items := make([]string, len(s.values))
	for i, v := range s.values {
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

// communities splits the members of named communities by kind.
func (c *compiler) communities(names []string) []communitySet {
	std := communitySet{attr: "bgp_community"}
	large := communitySet{attr: "bgp_large_community"}
	extended := communitySet{attr: "bgp_ext_community"}
	for _, name := range names {
		for _, m := range c.root.Get("policy-options").Entry("community", name).Strs("members") {
			v := "(" + strings.ReplaceAll(m, ":", ",") + ")"
			switch {
			case isExtended(m):
				extended.values = append(extended.values, v)
			case strings.Count(m, ":") == 2:
				large.values = append(large.values, v)
			default:
				std.values = append(std.values, v)
			}
		}
	}
	return slices.DeleteFunc([]communitySet{std, large, extended}, func(s communitySet) bool { return len(s.values) == 0 })
}

func (c *compiler) actions(then *config.Node, env map[string]string, fail failFunc) []string {
	var out []string
	for _, x := range [][2]string{{"local-preference", "bgp_local_pref"}, {"metric", "bgp_med"}} {
		v := then.Str(x[0])
		switch {
		case v == "":
		case v[0] == '+' || v[0] == '-':
			// An absent attribute counts as its default; and it must not wrap.
			def := map[string]string{"bgp_local_pref": "100", "bgp_med": "0"}[x[1]]
			out = append(out, fmt.Sprintf("if !defined(%s) then %s = %s", x[1], x[1], def))
			if v[0] == '-' {
				out = append(out, fmt.Sprintf("if %s < %s then %s = 0; else %s = %s - %s", x[1], v[1:], x[1], x[1], x[1], v[1:]))
			} else {
				out = append(out, fmt.Sprintf("%s = %s + %s", x[1], x[1], v[1:]))
			}
		default:
			out = append(out, x[1]+" = "+v)
		}
		if n, err := strconv.ParseUint(strings.TrimLeft(v, "+-"), 10, 32); v != "" && (err != nil || n > 1<<32-1) {
			fail("%s %s: too large", x[0], v)
		}
	}
	if v := then.Str("next-hop"); v != "" {
		out = append(out, "bgp_next_hop = "+v)
	}
	if n := then.Int("as-path-prepend", 0); n > 0 {
		own := env["local-as"]
		if _, unknown := env[checking]; own == "" && !unknown {
			fail("as-path-prepend needs routing-options autonomous-system")
		}
		out = append(out, slices.Repeat([]string{"bgp_path.prepend(" + own + ")"}, n)...)
	}
	com := then.Get("community")
	if com.Has("set") {
		out = append(out, "bgp_community = -empty-", "bgp_large_community = ---empty---")
	}
	for _, s := range c.communities(slices.Concat(com.Strs("set"), com.Strs("add"))) {
		for _, v := range s.values {
			if strings.Contains(v, "*") {
				fail("community %s: a wildcard can only be matched or deleted", strings.ReplaceAll(strings.Trim(v, "()"), ",", ":"))
			}
			out = append(out, s.attr+".add("+v+")")
		}
	}
	for _, s := range c.communities(com.Strs("delete")) {
		out = append(out, s.attr+".delete("+s.set()+")")
	}
	for _, a := range then.Strs("apply") {
		out = append(out, c.apply(a, env, fail)+"()")
	}
	for _, v := range []string{"accept", "reject"} {
		if then.Has(v) {
			out = append(out, v)
		}
	}
	return out
}

// apply compiles a nested call. While a policy is checked without being used,
// some variables have no value yet, and the arguments cannot be checked.
func (c *compiler) apply(use string, env map[string]string, fail failFunc) string {
	for _, v := range variable.FindAllString(use, -1) {
		if val, ok := env[v[1:]]; ok && val == "" {
			return ""
		}
	}
	if env["peer-address"] == "" {
		return ""
	}
	return c.compile(use, env, fail)
}
