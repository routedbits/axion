package config

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/test/fuzz"
)

func testSchema(t testing.TB) *schema.Node {
	t.Helper()
	leaf := func(name string, typ schema.Type) *schema.Node {
		return &schema.Node{Name: name, Help: "the " + name, Kind: schema.Leaf, Type: typ}
	}
	secret := leaf("secret", schema.Text)
	secret.Secret = true
	plain := leaf("plain", schema.Text)
	plain.Transform = func(v string) (string, string, error) {
		if v == "bad" {
			return "", "", errors.New("too weak")
		}
		return "secret", "hashed-" + v, nil
	}
	peerAS := leaf("peer-as", schema.Uint(1, 4294967295))
	peerAS.Required = true
	root, err := schema.Merge([]*schema.Node{
		{Name: "system", Help: "System", Children: []*schema.Node{
			leaf("host-name", schema.Name), secret, plain,
			{Name: "dns", Help: "Servers", Kind: schema.LeafList, Type: schema.Address},
		}},
		{Name: "interfaces", Help: "Interfaces", Kind: schema.List, Grouped: true, Type: schema.Name, Children: []*schema.Node{
			leaf("description", schema.Text), leaf("mtu", schema.Uint(68, 9000)),
			{Name: "disable", Help: "Disable", Kind: schema.Flag},
		}},
		{Name: "policy", Help: "Policy", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
			{Name: "term", Help: "Term", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
				leaf("then", schema.Enum("accept", "reject")),
			}},
		}},
		{Name: "neighbor", Help: "Peer", Kind: schema.List, Type: schema.Address, Children: []*schema.Node{
			peerAS,
			{Name: "import", Help: "Policies", Kind: schema.LeafList, Type: schema.Name, Ref: []string{"policy"}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return root
}

const sample = `system {
    host-name r1;
    secret "s3 \"cr\\et";
    dns [ 192.0.2.53 2001:db8::53 ];
}
interfaces {
    eth0 {
        description "Uplink; to {ACME}";
        mtu 1500;
    }
    eth1 {
        disable;
    }
}
policy IN {
    term b {
        then accept;
    }
    term a {
        then reject;
    }
}
policy EMPTY;
neighbor 192.0.2.1 {
    peer-as 65001;
    import IN;
}
`

func parse(t testing.TB, text string) *Node {
	t.Helper()
	n := New(testSchema(t))
	if err := n.ParseText(text); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestEveryFormatRoundTrips(t *testing.T) {
	n := parse(t, sample)
	if got := Text(n, Options{}); got != sample {
		t.Errorf("text:\n%s\nwant:\n%s", got, sample)
	}
	viaSet := New(n.Schema)
	if err := viaSet.ParseSet(SetCommands(n, Options{})); err != nil {
		t.Fatal(err)
	}
	if !viaSet.Equal(n) {
		t.Errorf("set commands lost information:\n%s", Text(viaSet, Options{}))
	}
	viaJSON := New(n.Schema)
	if err := viaJSON.ParseJSON(JSON(n, Options{})); err != nil {
		t.Fatal(err)
	}
	if !viaJSON.Equal(n) {
		t.Errorf("JSON lost information:\n%s\n%s", JSON(n, Options{}), Text(viaJSON, Options{}))
	}
}

func TestQuotedStrings(t *testing.T) {
	for in, want := range map[string]string{`"a\nb"`: "a\nb", `"\\n"`: `\n`, `"\"x\""`: `"x"`, `"^\d+$"`: `^\d+$`, `"a#b"`: "a#b"} {
		words, err := Words(in)
		if err != nil || len(words) != 1 || words[0] != want {
			t.Errorf("%s: %q, %v", in, words, err)
			continue
		}
		if again, err := Words(quote(want)); err != nil || len(again) != 1 || again[0] != want {
			t.Errorf("%s does not survive quoting: %q, %v", in, again, err)
		}
	}
}

func TestStatementsAreKeptInSchemaOrder(t *testing.T) {
	n := New(testSchema(t))
	for _, l := range []string{"interfaces eth0 mtu 1500", "interfaces eth0 description x", "system host-name a"} {
		if err := n.Set(strings.Fields(l)); err != nil {
			t.Fatal(err)
		}
	}
	want := "system {\n    host-name a;\n}\ninterfaces {\n    eth0 {\n        description x;\n        mtu 1500;\n    }\n}\n"
	if got := Text(n, Options{}); got != want {
		t.Errorf("got:\n%s", got)
	}
}

func TestParseAcceptsCompactAndCommentedInput(t *testing.T) {
	n := parse(t, "# c\n/* multi\nline */ interfaces eth0 mtu 1500;; interfaces { eth1 {} }")
	if n.Entry("interfaces", "eth0").Int("mtu", 0) != 1500 || n.Entry("interfaces", "eth1") == nil {
		t.Errorf("got:\n%s", Text(n, Options{}))
	}
}

func TestParseErrorsNameTheLine(t *testing.T) {
	tests := map[string]struct{ in, want string }{
		"unknown":          {"system {\n  bogus 1;\n}", `line 2: system bogus ...: unknown statement "bogus"`},
		"unknown block":    {"\nbogus {\n}", "line 2: bogus: unknown statement"},
		"bad value":        {"interfaces {\neth0 {\nmtu 5;\n}\n}", "line 3: interfaces eth0 mtu 5:"},
		"missing semi":     {"system {\nhost-name a\n}", `line 2: missing ";"`},
		"missing semi end": {"system host-name a", `line 1: missing ";"`},
		"missing brace":    {"system {", `missing "}"`},
		"extra brace":      {"}", `line 1: unexpected "}"`},
		"nameless block":   {"{ }", `line 1: unexpected "{"`},
		"open string":      {"system secret \"abc", "line 1: string is not closed"},
		"open comment":     {"\n/* x", "line 2: comment is not closed"},
		"open list":        {"system dns [ 192.0.2.1;", `line 1: missing "]"`},
		"nested list":      {"system dns [ [", `line 1: unexpected "["`},
		"stray bracket":    {"system dns ];", `line 1: unexpected "]"`},
		"extra word":       {"system host-name a b;", "line 1: system host-name ...: unexpected text after the value"},
		"no value":         {"system host-name;", "missing <name>"},
		"no key":           {"policy;", "missing <name>"},
		"flag with value":  {"interfaces eth0 disable yes;", `unexpected "yes"`},
		"bare container":   {"system;", "incomplete statement"},
		"bad key":          {"neighbor x { peer-as 1; }", "not an IP address"},
		"deep":             {strings.Repeat("interfaces { ", 40), "expected"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			err := New(testSchema(t)).ParseText(tt.in)
			if err == nil {
				t.Fatal("accepted")
			}
			if name != "deep" && !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestRejectedSetLeavesNoDebris(t *testing.T) {
	n := New(testSchema(t))
	if err := n.Set([]string{"interfaces", "eth0", "mtu", "1"}); err == nil {
		t.Fatal("accepted")
	}
	if len(n.Children) != 0 {
		t.Errorf("left behind: %s", Text(n, Options{}))
	}
}

func TestSetReplacesLeafAndExtendsLeafList(t *testing.T) {
	n := parse(t, sample)
	for _, l := range []string{"system host-name r2", "system dns 192.0.2.54", "system dns 192.0.2.53"} {
		if err := n.Set(strings.Fields(l)); err != nil {
			t.Fatal(err)
		}
	}
	if got := n.Get("system").Str("host-name"); got != "r2" {
		t.Errorf("host-name = %s", got)
	}
	if got := strings.Join(n.Get("system").Strs("dns"), " "); got != "192.0.2.53 2001:db8::53 192.0.2.54" {
		t.Errorf("dns = %s", got)
	}
}

func TestTransformStoresInSibling(t *testing.T) {
	n := New(testSchema(t))
	if err := n.Set([]string{"system", "plain", "pw"}); err != nil {
		t.Fatal(err)
	}
	if got := Text(n, Options{}); got != "system {\n    secret hashed-pw;\n}\n" {
		t.Errorf("got %s", got)
	}
	if err := n.Set([]string{"system", "plain", "bad"}); err == nil {
		t.Error("transform error ignored")
	}
}

func TestDelete(t *testing.T) {
	tests := []struct {
		path string
		gone string // must no longer appear
		err  string
	}{
		{"system host-name", "host-name", ""},
		{"system dns 2001:DB8::53", "2001:db8::53", ""},
		{"system", "system", ""},
		{"interfaces eth1 disable", "disable", ""},
		{"interfaces eth1", "eth1", ""},
		{"interfaces", "interfaces", ""},
		{"policy IN term b", "term b", ""},
		{"", "system", ""},
		{"system bogus", "", "unknown statement"},
		{"interfaces eth9", "", "not found"},
		{"interfaces eth1 disable x", "", "unexpected"},
		{"system dns 192.0.2.99", "", "not found"},
		{"neighbor x", "", "not an IP address"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			n := parse(t, sample)
			err := n.Delete(strings.Fields(tt.path))
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Errorf("err = %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := Text(n, Options{}); strings.Contains(got, tt.gone) {
				t.Errorf("%q still in:\n%s", tt.gone, got)
			}
		})
	}
}

func TestDeletePrunesEmptyContainersButKeepsListEntries(t *testing.T) {
	n := parse(t, "system { dns 192.0.2.1; } interfaces { eth1 { disable; } }")
	for _, p := range []string{"system dns 192.0.2.1", "interfaces eth1 disable"} {
		if err := n.Delete(strings.Fields(p)); err != nil {
			t.Fatal(err)
		}
	}
	if got := Text(n, Options{}); got != "interfaces {\n    eth1;\n}\n" {
		t.Errorf("got:\n%s", got)
	}
	if err := New(n.Schema).Delete([]string{"interfaces"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting an empty list: %v", err)
	}
}

func TestMove(t *testing.T) {
	terms := func(n *Node) string {
		var s []string
		for _, e := range n.Entry("policy", "P").Entries("term") {
			s = append(s, e.Key)
		}
		return strings.Join(s, "")
	}
	const in = "policy P { term a; term b; term c; }"
	tests := []struct {
		entry, ref string
		after      bool
		want       string
	}{
		{"c", "a", false, "cab"}, {"a", "b", true, "bac"}, {"a", "c", true, "bca"}, {"a", "a", true, "abc"},
	}
	for _, tt := range tests {
		n := parse(t, in)
		if err := n.Move([]string{"policy", "P", "term", tt.entry}, tt.ref, tt.after); err != nil {
			t.Fatal(err)
		}
		if got := terms(n); got != tt.want {
			t.Errorf("move %s ref %s after=%v: %s, want %s", tt.entry, tt.ref, tt.after, got, tt.want)
		}
	}
	for _, bad := range [][]string{
		{"policy"}, {"system", "host-name"}, {"policy", "P", "term", "x"}, {"policy", "X", "term", "a"}, {"policy", "P", "bogus", "a"},
	} {
		if err := parse(t, in).Move(bad, "a", false); err == nil {
			t.Errorf("Move(%v) accepted", bad)
		}
	}
}

func TestTextAt(t *testing.T) {
	n := parse(t, sample)
	tests := map[string]string{
		"system host-name":          "host-name r1;\n",
		"interfaces eth1":           "disable;\n",
		"interfaces":                "eth0 {\n    description \"Uplink; to {ACME}\";\n    mtu 1500;\n}\neth1 {\n    disable;\n}\n",
		"policy IN term":            "term b {\n    then accept;\n}\nterm a {\n    then reject;\n}\n",
		"policy IN term a":          "then reject;\n",
		"":                          sample,
		"neighbor 192.0.2.1 import": "import IN;\n",
	}
	for path, want := range tests {
		got, err := TextAt(n, strings.Fields(path), Options{})
		if err != nil || got != want {
			t.Errorf("%q: %v\n%s\nwant:\n%s", path, err, got, want)
		}
	}
	if _, err := TextAt(n, []string{"system", "bogus"}, Options{}); err == nil {
		t.Error("unknown path accepted")
	}
}

func TestSecretsAreHiddenInEveryFormat(t *testing.T) {
	n := New(testSchema(t))
	if err := n.Set([]string{"system", "secret", "hunter2"}); err != nil {
		t.Fatal(err)
	}
	o := Options{HideSecrets: true}
	for name, out := range map[string]string{
		"text": Text(n, o), "set": SetCommands(n, o), "json": string(JSON(n, o)), "diff": Diff(New(n.Schema), n, o),
	} {
		if strings.Contains(out, "hunter2") || !strings.Contains(out, hidden) {
			t.Errorf("%s: %s", name, out)
		}
	}
}

func TestDiff(t *testing.T) {
	old := parse(t, `system { host-name a; dns 192.0.2.1; }
interfaces { eth0 { mtu 1500; } eth1 { mtu 1500; } }
policy P { term a; term b; }`)
	new := parse(t, `system { host-name b; dns [ 192.0.2.1 192.0.2.2 ]; }
interfaces { eth0 { mtu 1500; disable; } }
policy P { term b; term a; }
policy Q;`)
	want := `[edit]
-  interfaces {
-      eth1 {
-          mtu 1500;
-      }
-  }
+  policy Q;
[edit system]
-  host-name a;
+  host-name b;
-  dns 192.0.2.1;
+  dns [ 192.0.2.1 192.0.2.2 ];
[edit interfaces eth0]
+  disable;
[edit policy P]
!  term b { ... }
!  term a { ... }
`
	if got := Diff(old, new, Options{}); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if got := Diff(old, old.Clone(), Options{}); got != "" {
		t.Errorf("diff with itself: %s", got)
	}
}

func TestCloneIsIndependent(t *testing.T) {
	n := parse(t, sample)
	c := n.Clone()
	if err := c.Set([]string{"system", "dns", "192.0.2.99"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete([]string{"interfaces", "eth0", "mtu"}); err != nil {
		t.Fatal(err)
	}
	if got := Text(n, Options{}); got != sample {
		t.Errorf("original changed:\n%s", got)
	}
}

func TestParseSetRejects(t *testing.T) {
	for in, want := range map[string]string{
		"set system host-name a\nfrob x": "line 2: expected",
		"set system bogus":               "line 1: system bogus",
		"set system secret \"x":          "string is not closed",
		"set system {":                   "unexpected",
	} {
		if err := New(testSchema(t)).ParseSet(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestParseJSON(t *testing.T) {
	n := New(testSchema(t))
	in := `{"interfaces":[{"name":"eth0","mtu":1500,"disable":true}],"system":{"dns":["192.0.2.1"]}}`
	if err := n.ParseJSON([]byte(in)); err != nil {
		t.Fatal(err)
	}
	if e := n.Entry("interfaces", "eth0"); e.Int("mtu", 0) != 1500 || !e.Has("disable") {
		t.Errorf("got %s", Text(n, Options{}))
	}
	for _, bad := range []string{
		`[]`, `{"system":null}`, `{"interfaces":[{"mtu":1}]}`, `{"interfaces":[1]}`, `{"bogus":{}}`,
		`{"interfaces":[{"name":"eth0","disable":false}]}`, `{"interfaces":[{"name":"0"}]}`, `{"system":{"dns":["x"]}}`,
		`{"interfaces":[{"name":"eth0","mtu":"x"}]}`,
	} {
		if err := New(n.Schema).ParseJSON([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestValidate(t *testing.T) {
	if errs := Validate(parse(t, sample)); len(errs) != 0 {
		t.Errorf("valid configuration: %v", errs)
	}
	errs := Validate(parse(t, "neighbor 192.0.2.1 { import [ NOPE ]; }"))
	if len(errs) != 2 {
		t.Fatalf("got %v", errs)
	}
	all := errors.Join(errs...).Error()
	for _, want := range []string{
		`neighbor 192.0.2.1: missing mandatory statement "peer-as"`,
		`neighbor 192.0.2.1 import: policy "NOPE" is not defined`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in %s", want, all)
		}
	}
}

func TestComplete(t *testing.T) {
	n := parse(t, sample)
	tests := map[string]string{
		"":                          "system interfaces policy neighbor",
		"system":                    "host-name secret plain dns",
		"interfaces":                "eth0 eth1 <name>",
		"interfaces new":            "description mtu disable",
		"interfaces eth0 mtu":       "<68..9000>",
		"interfaces eth0 mtu 1500":  "",
		"interfaces eth0 disable":   "",
		"policy IN term":            "b a <name>",
		"policy IN term a then":     "accept reject",
		"neighbor 192.0.2.1 import": "IN EMPTY <name>",
		"bogus":                     "",
	}
	for path, want := range tests {
		var got []string
		for _, c := range Complete(n, strings.Fields(path)) {
			got = append(got, c.Word)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%q: got %q, want %q", path, strings.Join(got, " "), want)
		}
	}
}

func TestAccessorsTolerateMissingParts(t *testing.T) {
	var n *Node
	if n.Get("a", "b") != nil || n.Entries("a") != nil || n.Entry("a", "b") != nil || n.Has("a") ||
		n.Str("a") != "" || n.Int("a", 7) != 7 || n.Strs("a") != nil {
		t.Error("nil node returned something")
	}
}

func FuzzParseText(f *testing.F) {
	f.Add(sample)
	f.Add(`a "\`)
	f.Add("system { dns [ ")
	s := testSchema(f)
	f.Fuzz(func(t *testing.T, in string) {
		fuzz.Limit(t)
		n := New(s)
		if n.ParseText(in) != nil {
			return
		}
		again := New(s)
		if err := again.ParseText(Text(n, Options{})); err != nil {
			t.Fatalf("own output rejected: %v", err)
		}
		if !again.Equal(n) {
			t.Fatal("output does not round-trip")
		}
	})
}

// Errors end up in the log and with users who may not see secrets.
func TestErrorsDoNotContainSecrets(t *testing.T) {
	long := "hunter2" + strings.Repeat("x", 300)
	for _, text := range []string{
		"system { new-secret hunter2; }", "system { new { key hunter2; } }", "system { secret " + long + "; }", "system { secret hunter2 hunter2; }",
		`system { plain "bad" hunter2; }`, "system { plain " + long + "; }",
	} {
		n := New(testSchema(t))
		if err := n.ParseText(text); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%.40s: %v", text, err)
		}
	}
	for _, line := range []string{"set system new-secret hunter2", "set system secret " + long, "set system secret a hunter2"} {
		if err := New(testSchema(t)).ParseSet(line); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%.40s: %v", line, err)
		}
	}
	for _, text := range []string{`{"system":{"new-secret":"hunter2"}}`, `{"system":{"secret":"` + long + `"}}`} {
		if err := New(testSchema(t)).ParseJSON([]byte(text)); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%.40s: %v", text, err)
		}
	}
	// Others help to find the mistake.
	if err := New(testSchema(t)).ParseText("neighbor 192.0.2.1 { peer-as x7; }"); err == nil || !strings.Contains(err.Error(), "neighbor 192.0.2.1 peer-as x7") {
		t.Error(err)
	}
}

// TestErrorsAreShort: what was pasted at the wrong place is not repeated. It may be a key.
func TestErrorsAreShort(t *testing.T) {
	key := "-----BEGIN PRIVATE KEY-----\nhunter2\n-----END PRIVATE KEY-----\n"
	long := "hunter2" + strings.Repeat("x", 80)
	for _, v := range []string{key, long} {
		quoted := strconv.Quote(v)
		for name, f := range map[string]func(*Node) error{
			"value":        func(n *Node) error { return n.Set([]string{"system", "host-name", v}) },
			"second value": func(n *Node) error { return n.Set([]string{"system", "host-name", "a", v}) },
			"list":         func(n *Node) error { return n.Set([]string{"system", "dns", v}) },
			"key":          func(n *Node) error { return n.Set([]string{"neighbor", v, "peer-as", "1"}) },
			"flag":         func(n *Node) error { return n.Set([]string{"interfaces", "eth0", "disable", v}) },
			"statement":    func(n *Node) error { return n.Set([]string{"system", v}) },
			"block":        func(n *Node) error { return n.ParseText("neighbor " + quoted + " { peer-as 1; }") },
			"text":         func(n *Node) error { return n.ParseText("system { host-name " + quoted + "; }") },
			"set":          func(n *Node) error { return n.ParseSet(quoted + " x") },
			"json":         func(n *Node) error { return n.ParseJSON([]byte(`{"neighbor":{` + quoted + `:{"peer-as":1}}}`)) },
			"delete":       func(n *Node) error { return n.Delete([]string{"system", "host-name", v}) },
			"delete key":   func(n *Node) error { return n.Delete([]string{"neighbor", v}) },
			"lookup":       func(n *Node) error { _, err := n.Lookup([]string{"system", v}); return err },
			"lookup below": func(n *Node) error { _, err := n.Lookup([]string{"system", "host-name", v}); return err },
			"rename":       func(n *Node) error { _, err := n.Rename([]string{"policy", v}, []string{"policy", "B"}); return err },
			"move":         func(n *Node) error { return n.Move([]string{"neighbor", v}, "192.0.2.1", false) },
			"copy":         func(n *Node) error { return n.Copy([]string{"policy", "A"}, []string{"policy", v}) },
		} {
			n := New(testSchema(t))
			if err := n.ParseText("policy A;"); err != nil {
				t.Fatal(err)
			}
			if err := f(n); err == nil || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	// Without quotes, each line of a key is a value of its own.
	words := "-----BEGIN EC PRIVATE KEY----- hunter2a hunter2b -----END EC PRIVATE KEY-----"
	for _, at := range []string{"system host-name", "system dns", "interfaces eth0 disable", "interfaces eth0 mtu", "system", "neighbor", "neighbor 192.0.2.1", "neighbor 192.0.2.1 peer-as"} {
		path := append(strings.Fields(at), strings.Fields(words)...)
		for name, f := range map[string]func(*Node) error{
			"set":      func(n *Node) error { return n.Set(path) },
			"delete":   func(n *Node) error { return n.Delete(path) },
			"lookup":   func(n *Node) error { _, err := n.Lookup(path); return err },
			"text":     func(n *Node) error { return n.ParseText(at + " " + words + ";") },
			"block":    func(n *Node) error { return n.ParseText(at + " " + words + " { }") },
			"commands": func(n *Node) error { return n.ParseSet("set " + at + " " + words) },
		} {
			n := New(testSchema(t))
			if err := n.ParseText("system { host-name a; dns 192.0.2.1; } interfaces { eth0 { mtu 1500; disable; } }"); err != nil {
				t.Fatal(err)
			}
			if err := f(n); err == nil || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("%s %s: %v", name, at, err)
			}
		}
	}
	for _, path := range [][]string{{"system", "secret", "hunter2"}, {"system", "secrte", "hunter2"}} {
		n := New(testSchema(t))
		if err := n.Delete(path); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("delete: %v", err)
		}
		if _, err := n.Lookup(path); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("lookup: %v", err)
		}
	}
	if err := New(testSchema(t)).Delete([]string{"system", "host-name", "a"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("err = %v", err)
	}
}
