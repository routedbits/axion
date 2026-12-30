package schema

import (
	"strings"
	"testing"
)

func TestTypes(t *testing.T) {
	key := strings.Repeat("A", 43) + "="
	tests := []struct {
		name string
		typ  Type
		in   string
		want string // "" means rejected
	}{
		{"enum", Enum("a", "b"), "b", "b"},
		{"enum other", Enum("a", "b"), "c", ""},
		{"uint canonical", Uint(1, 10), "007", "7"},
		{"domain", Domain, "Lab.Example.net", "lab.example.net"},
		{"domain of one part", Domain, "lan", "lan"},
		{"domain with syntax", Domain, "a.net\nnameserver 192.0.2.1", ""},
		{"domain that is an address", Domain, "192.0.2.1", ""},
		{"uint low", Uint(1, 10), "0", ""},
		{"uint high", Uint(1, 10), "11", ""},
		{"uint negative", Uint(0, 10), "-1", ""},
		{"bandwidth", Bandwidth, "2500M", ""},
		{"bandwidth canonical", Bandwidth, "2500m", "2500m"},
		{"bandwidth fraction", Bandwidth, "2.5g", "2500m"},
		{"bandwidth in bits", Bandwidth, "1000000000", "1g"},
		{"bandwidth low", Bandwidth, "9k", ""},
		{"bandwidth high", Bandwidth, "2000g", ""},
		{"bandwidth not a number", Bandwidth, "nan", ""},
		{"bandwidth unit only", Bandwidth, "m", ""},
		{"name", Name, "to-peer_1.x", "to-peer_1.x"},
		{"name injection", Name, `a"; drop`, ""},
		{"name leading digit", Name, "1a", ""},
		{"text", Text, "Uplink: ACME (10G)", "Uplink: ACME (10G)"},
		{"text newline", Text, "a\nb", ""},
		{"text long", Text, strings.Repeat("x", 256), ""},
		{"lines", Lines, "a\nb", "a\nb"},
		{"lines with escape sequence", Lines, "a\x1b[2J", ""},
		{"lines long", Lines, strings.Repeat("x", 4097), ""},
		{"address v6 canonical", Address, "2001:DB8:0::1", "2001:db8::1"},
		{"address zone", Address, "fe80::1%eth0", ""},
		{"address mapped", Address, "::ffff:1.2.3.4", ""},
		{"ipv4", IPv4, "192.0.2.1", "192.0.2.1"},
		{"ipv4 given v6", IPv4, "::1", ""},
		{"interface address keeps host bits", InterfaceAddress, "192.0.2.1/24", "192.0.2.1/24"},
		{"interface address without length", InterfaceAddress, "192.0.2.1", ""},
		{"prefix", Prefix, "192.0.2.0/24", "192.0.2.0/24"},
		{"prefix host bits", Prefix, "192.0.2.1/24", ""},
		{"prefix garbage", Prefix, "x", ""},
		{"endpoint", Endpoint, "192.0.2.1:51820", "192.0.2.1:51820"},
		{"endpoint v6", Endpoint, "[2001:DB8::1]:51820", "[2001:db8::1]:51820"},
		{"endpoint port 0", Endpoint, "192.0.2.1:0", ""},
		{"key", Key32, key, key},
		{"key short", Key32, "AAAA", ""},
		{"port", PortRange, "179", "179"},
		{"port range", PortRange, "1000-2000", "1000-2000"},
		{"port range collapses", PortRange, "5-5", "5"},
		{"port range reversed", PortRange, "20-10", ""},
		{"port zero", PortRange, "0", ""},
		{"port overflow", PortRange, "1-65536", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.typ.Parse(tt.in)
			if (err != nil) != (tt.want == "") || got != tt.want {
				t.Errorf("Parse(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
			}
		})
	}
}

func leaf(name string) *Node { return &Node{Name: name, Help: "h", Kind: Leaf, Type: Text} }

func box(name string, c ...*Node) *Node { return &Node{Name: name, Help: "h", Children: c} }

func TestMergeCombinesContainersWithoutTouchingInputs(t *testing.T) {
	a, b := box("protocols", leaf("bgp")), box("protocols", leaf("ospf"))
	root, err := Merge([]*Node{a}, []*Node{b})
	if err != nil {
		t.Fatal(err)
	}
	p := root.Child("protocols")
	if p.Child("bgp") == nil || p.Child("ospf") == nil {
		t.Errorf("children not combined: %v", p.Children)
	}
	if len(a.Children) != 1 {
		t.Error("Merge modified its input")
	}
}

func TestMergeRejectsBadSchemas(t *testing.T) {
	tests := map[string][]*Node{
		"clash":         {leaf("a"), leaf("a")},
		"no help":       {{Name: "a"}},
		"no type":       {{Name: "a", Help: "h", Kind: Leaf}},
		"reserved":      {leaf("name")},
		"nested double": {box("a", leaf("b"), leaf("b"))},
	}
	for name, nodes := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Merge(nodes); err == nil {
				t.Error("accepted")
			}
		})
	}
}
