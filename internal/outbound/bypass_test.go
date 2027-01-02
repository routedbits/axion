package outbound

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// bypasses are parts of the standard library that connect, or decide whom to trust,
// without this package.
var bypasses = map[string][]string{
	"crypto/tls":  {"Dial", "DialWithDialer", "Dialer", "Client"},
	"crypto/x509": {"NewCertPool", "SystemCertPool", "SetFallbackRoots", "VerifyOptions"},
	"net/http":    {"DefaultTransport", "Transport"},
}

// TestNothingConnectsOnItsOwn finds connections with TLS that would not know the private
// authorities of the configuration. Those that have nothing to do with them say why in a
// comment. http.DefaultClient and http.Get are fine: Install gives them Management.
func TestNothingConnectsOnItsOwn(t *testing.T) {
	const excuse = "// not outbound:"
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
				strings.Contains(filepath.ToSlash(path), "internal/outbound/") {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, at := range connections(t, path, b, excuse) {
				t.Errorf("%s: use internal/outbound instead, or say with %q why the authorities do not matter", at, excuse)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// The search itself.
	const found = `package x
import ( "crypto/tls"; web "net/http"; . "crypto/x509" )
var a = web.Client{Transport: x}
var b = web.Client{}
var c = &web.Transport{}
var d = tls.Dialer{}
// not outbound: a socket
var e = &web.Transport{}
var f = tls.Config{RootCAs: x}
var g = tls.Config{ServerName: "x"}
var h = web.DefaultClient
var i web.Client
var j = new(web.Client)
var k = web.Client{Transport: nil}
func l() { g.InsecureSkipVerify = true }
func m() { g.RootCAs = nil }
`
	if got := connections(t, "x.go", []byte(found), excuse); !slices.Equal(got, []string{"x.go:2", "x.go:4", "x.go:5", "x.go:6", "x.go:9", "x.go:12", "x.go:13", "x.go:14", "x.go:15", "x.go:16"}) {
		t.Errorf("found %v", got)
	}
}

// connections returns the places in a file that connect on their own.
func connections(t *testing.T, path string, text []byte, excuse string) (out []string) {
	files := token.NewFileSet()
	f, err := parser.ParseFile(files, path, text, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{} // packages by their name in this file
	for _, i := range f.Imports {
		p := strings.Trim(i.Path.Value, `"`)
		name := p[strings.LastIndex(p, "/")+1:]
		if i.Name != nil {
			name = i.Name.Name
		}
		names[name] = p
		if name == "." && bypasses[p] != nil {
			out = append(out, path+":"+strconv.Itoa(files.Position(i.Pos()).Line)) // hides where things are from
		}
	}
	excused := map[int]bool{}
	for _, c := range f.Comments {
		if strings.HasPrefix(c.List[0].Text, excuse) {
			excused[files.Position(c.End()).Line] = true
		}
	}
	is := func(n ast.Node) (pkg, name string) {
		if s, ok := n.(*ast.SelectorExpr); ok {
			if x, ok := s.X.(*ast.Ident); ok {
				return names[x.Name], s.Sel.Name
			}
		}
		return "", ""
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		pkg, name := is(n)
		bad := slices.Contains(bypasses[pkg], name)
		client := func(n ast.Node) bool { pkg, name := is(n); return pkg+"."+name == "net/http.Client" }
		switch x := n.(type) {
		case *ast.ValueSpec:
			bad = len(x.Values) == 0 && client(x.Type)
		case *ast.CallExpr:
			f, _ := x.Fun.(*ast.Ident)
			bad = f != nil && f.Name == "new" && client(x.Args[0])
		case *ast.AssignStmt:
			for _, l := range x.Lhs {
				s, ok := l.(*ast.SelectorExpr)
				bad = bad || ok && (s.Sel.Name == "RootCAs" || s.Sel.Name == "InsecureSkipVerify")
			}
		}
		if c, ok := n.(*ast.CompositeLit); ok {
			keys := map[string]bool{}
			for _, e := range c.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					if k, ok := kv.Key.(*ast.Ident); ok {
						v, _ := kv.Value.(*ast.Ident)
						keys[k.Name] = v == nil || v.Name != "nil"
					}
				}
			}
			switch pkg, name := is(c.Type); pkg + "." + name {
			case "net/http.Client":
				bad = !keys["Transport"] // this would be http.DefaultTransport
			case "crypto/tls.Config":
				bad = keys["RootCAs"] || keys["InsecureSkipVerify"]
			}
		}
		line := files.Position(n.Pos()).Line
		if at := path + ":" + strconv.Itoa(line); bad && !excused[line] && !excused[line-1] && !slices.Contains(out, at) {
			out = append(out, at)
		}
		return true
	})
	return out
}
