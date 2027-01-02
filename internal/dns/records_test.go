package dns

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/routedbits/axion/test/fuzz"
)

func TestEdit(t *testing.T) {
	ttl := uint32(60)
	const zone = "$TTL 300\n@ SOA ns hostmaster 1 3600 600 86400 300\n@ NS ns\nns A 192.0.2.53\n"
	for _, tt := range []struct {
		name, text, want string
		c                Change
		r                Records
		v                Values
	}{
		{"replace", zone + "www 600 A 192.0.2.1 ; old\nwww A 192.0.2.2\nx A 192.0.2.3\n", zone + "x A 192.0.2.3\nwww.example.net. 600 A 192.0.2.9\n",
			SetRecords, Records{"www", "a"}, Values{Values: []string{"192.0.2.9"}}},
		{"new, with a TTL", zone + "; end", zone + "; end\nwww.example.net. 60 A 192.0.2.9\n", SetRecords, Records{"WWW.example.net.", "A"}, Values{&ttl, []string{"192.0.2.9"}}},
		{"add", zone + "www A 192.0.2.1\n", zone + "www A 192.0.2.1\nwww.example.net. 300 A 192.0.2.9\n", AddRecords, Records{"www", "A"}, Values{Values: []string{"192.0.2.9"}}},
		{"the name of others", zone + "www A 192.0.2.1\n  ; note\n\tAAAA 2001:db8::1\n\tTXT (\n a )\n", zone + "  ; note\nwww.example.net.\tAAAA 2001:db8::1\n\tTXT (\n a )\n", DeleteRecords, Records{"www", "A"}, Values{}},
		{"all that follow", zone + "www A 192.0.2.1\n\tA 192.0.2.2\n\tAAAA 2001:db8::1\n", zone + "www.example.net.\tAAAA 2001:db8::1\n", DeleteRecords, Records{"www", "A"}, Values{}},
		{"another origin", zone + "$ORIGIN sub.example.net.\na A 192.0.2.1\n", zone + "$ORIGIN sub.example.net.\na A 192.0.2.1\n$ORIGIN example.net.\nexample.net. MX 10 mail\n",
			SetRecords, Records{"@", "MX"}, Values{Values: []string{"10 mail"}}},
		{"the number of a type", zone + "www TYPE01 \\# 4 C0000201\nwww TYPE28 \\# 16 20010db8000000000000000000000001\n", zone + "www TYPE28 \\# 16 20010db8000000000000000000000001\n", DeleteRecords, Records{"www", "A"}, Values{}},
		{"more than a value", zone, "", SetRecords, Records{"x", "A"}, Values{Values: []string{"192.0.2.1\nwww A 192.0.2.2"}}},
		{"only a comment", zone, "", SetRecords, Records{"x", "A"}, Values{Values: []string{"; 192.0.2.1"}}},
		{"no value", zone, "", SetRecords, Records{"x", "A"}, Values{}},
		{"two names", zone, "", SetRecords, Records{"x A 192.0.2.1\ny", "A"}, Values{Values: []string{"192.0.2.1"}}},
		{"no type", zone, "", SetRecords, Records{"x", "60 A"}, Values{Values: []string{"192.0.2.1"}}},
		{"outside", zone, "", SetRecords, Records{"www.example.org.", "A"}, Values{Values: []string{"192.0.2.1"}}},
		{"keys", zone, "", SetRecords, Records{"@", "type48"}, Values{Values: []string{"257 3 13 AAAA"}}},
		{"not there", zone, "", DeleteRecords, Records{"ns", "AAAA"}, Values{}},
	} {
		got, _, err := edit("example.net", tt.text, tt.c, tt.r, tt.v)
		if got != tt.want || (err != nil) != (tt.want == "") {
			t.Errorf("%s: %v\n%s", tt.name, err, got)
		}
	}
}

// content lists the records of a zone without those of one name and type.
func content(text, without string) (out []string, err error) {
	_, err = walk("example.net", text, func(e entry) error {
		if absolute(e.owner)+" "+e.kind != without {
			out = append(out, fmt.Sprintf("%q %q %q %q", e.owner, e.origin, e.ttl, e.words))
		}
		return nil
	})
	return out, err
}

// FuzzEdit: whatever a zone looks like, a change of some records leaves all others alone.
func FuzzEdit(f *testing.F) {
	f.Add(head+"www A 192.0.2.1\n\tAAAA ::1\n$ORIGIN x\nwww.example.net. ( A\n192.0.2.1 )\n A 192.0.2.2", "www", "A", "192.0.2.3")
	f.Add(head+"a\\000b TXT \"x;y\" ; z\n\tA 192.0.2.1\r\n", "a\\000b", "TXT", "\"( \\\" ;\" ; c")
	f.Fuzz(func(t *testing.T, text, name, kind, value string) {
		fuzz.Limit(t)
		for _, c := range []Change{SetRecords, AddRecords, DeleteRecords} {
			next, edited, err := edit("example.net", text, c, Records{name, kind}, map[bool]Values{false: {Values: []string{value}}}[c == DeleteRecords])
			if err != nil {
				continue
			}
			before, err := content(text, edited)
			if err != nil {
				t.Fatal(err)
			}
			after, err := content(next, edited)
			if err != nil || !slices.Equal(before, after) {
				t.Fatalf("%s: %v\n%q\n%q", edited, err, strings.Join(before, "\n"), strings.Join(after, "\n"))
			}
		}
	})
}
