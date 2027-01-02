package dns

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/test/fuzz"
)

const head = "$TTL 300\n@ SOA ns hostmaster 1 3600 600 86400 300\n@ NS ns\nns A 192.0.2.53\n"

func TestCheck(t *testing.T) {
	needsKnot(t)
	for _, tt := range []struct{ name, zone, text, want string }{
		{"usual", "example.net", head + "www 60 IN CNAME ns ; comment\n\tAAAA 2001:db8::1\n", "www.example.net: another record exists beside CNAME"},
		{"good", "example.net", head + "www AAAA 2001:db8::1\n    A 192.0.2.1\nt\\(x TXT \"a;b (\" ( \"c\"\n  \"$d\" )\n$ORIGIN sub.example.net.\nx.example.net. A 192.0.2.1\n@ A 192.0.2.2\n", ""},
		{"line ends", "example.net", strings.ReplaceAll(head, "\n", "\r\n"), ""},
		{"no line end", "example.net", head + "www A 192.0.2.1", ""},
		{"reverse", "0/25.2.0.192.in-addr.arpa", "@ 300 SOA a.example. b.example. 1 2 3 4 5\n@ 300 NS a.example.\n5 300 PTR h.example.\n", ""},
		{"syntax", "example.net", head + "www A 192.0.2.400\nmail MX x\n", "line 5: invalid IPv4 address\nline 6: invalid number"},
		{"glue", "example.net", "$TTL 300\n@ SOA ns hostmaster 1 3600 600 86400 300\n@ NS ns\n", "example.net: missing glue record"},
		{"empty", "example.net", "", "example.net: missing SOA at the zone apex"},
		{"include", "example.net", head + "$include /etc/passwd\n", "line 5: $INCLUDE is not possible, a zone is one text"},
		{"indented include", "example.net", head + "  $INCLUDE /etc/passwd\n", "line 5: $INCLUDE is not possible, a zone is one text"},
		{"hidden include", "example.net", head + "x TXT (\n$INCLUDE /etc/passwd\n)\n", "line 6: a line in parentheses begins with $"},
		{"generate", "example.net", head + "$GENERATE 1-2 a$ A 192.0.2.$\n", "line 5: $GENERATE is not possible here"},
		{"outside", "example.net", head + "www.example.org. A 192.0.2.1\n", "line 5: www.example.org. is not in the zone example.net"},
		{"almost inside", "example.net", head + "x\\.example.net. A 192.0.2.1\n", "line 5: x\\.example.net. is not in the zone example.net"},
		{"escaped inside", "example.net", head + "x.EX\\097mple.net. A 192.0.2.1\n", ""},
		{"origin outside", "example.net", head + "$ORIGIN example.org.\nwww A 192.0.2.1\n", "line 6: www is not in the zone example.net"},
		{"endless origin", "example.net", head + strings.Repeat("$ORIGIN a\n", 200), "line 126: a name has more than 255 bytes"},
		{"signature", "example.net", head + "www 300 IN TYPE46 \\# 0\n", "line 5: RRSIG is not possible here, the router makes these records itself"},
		{"key with zeros", "example.net", head + "@ type00048 \\# 6 01010d000102\n", "line 5: DNSKEY is not possible here, the router makes these records itself"},
		{"quotation", "example.net", head + "www TXT \"a\nb\"\n", "line 5: a quotation mark that is never closed"},
		{"parenthesis", "example.net", head + "www TXT ( \"a\"\n", "line 6: a parenthesis that is never closed"},
		{"too large", "example.net", head + strings.Repeat(";\n", MaxZone/2), "the zone is larger than 1048576 bytes"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := ""
			if err := Check(t.Context(), t.TempDir(), tt.zone, tt.text); err != nil {
				got = err.Error()
			}
			if got != tt.want {
				t.Errorf("%q instead of %q", got, tt.want)
			}
		})
	}
}

// FuzzZone looks for contents that make the check fail, or that hide a directive from it.
func FuzzZone(f *testing.F) {
	f.Add(head)
	f.Add("a TXT ( \"x\" ; y\n b ) \\\" \\046\n$ORIGIN x.\n")
	f.Fuzz(func(t *testing.T, text string) {
		fuzz.Limit(t)
		if _, err := check("example.net", text); err != nil {
			return
		}
		for l := range strings.Lines(text) {
			if l = strings.ToUpper(strings.Trim(l, " \t\r\n")); strings.HasPrefix(l, "$") && !strings.HasPrefix(l, "$TTL") && !strings.HasPrefix(l, "$ORIGIN") {
				t.Errorf("%q passes", l)
			}
		}
	})
}

// Examples of RFC 6605 and RFC 8080.
const (
	p256    = "GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ="
	edwards = "ODIyNjAzODQ2MjgwODAxMjI2NDUxOTAyMDQxNDIyNjI="
)

func TestKeys(t *testing.T) {
	for _, tt := range []struct{ algorithm, private, ds string }{
		{"ecdsap256sha256", p256, "example.net. IN DS 55648 13 2 B4C8C1FE2E7477127B27115656AD6256F424625BF5C1E2770CE6D6E37DF61D17"},
		{"ed25519", edwards, "example.com. IN DS 3613 15 2 3AA5AB37EFCE57F737FC1627013FEE07BDF241BD10F3B1964AB55C78E79A304B"},
	} {
		k := Key{Name: "k", Algorithm: tt.algorithm, Role: CSK, Private: tt.private}
		s, err := k.status(strings.Split(tt.ds, ". ")[0])
		if err != nil || s.DS != tt.ds {
			t.Errorf("%+v, %v", s, err)
		}
		// The same key as others write it.
		b, err := k.pem()
		if err != nil {
			t.Fatal(err)
		}
		other := k
		if other.Private, err = ParsePrivate(string(b)); err != nil {
			t.Fatal(err)
		}
		if o, err := other.status("example.net"); err != nil || o.Tag != s.Tag {
			t.Errorf("%+v, %v", o, err)
		}
		if other.Algorithm = "ecdsap384sha384"; other.Validate() == nil {
			t.Error("the key is for another algorithm")
		}
	}
	for _, s := range []string{"", "x", "AAAA", "-----BEGIN PRIVATE KEY-----\n", "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n"} {
		if got, err := ParsePrivate(s); err == nil {
			t.Errorf("%q became %q", s, got)
		}
	}
}

func TestCheckKeys(t *testing.T) {
	a := Key{Name: "a", Algorithm: "ecdsap256sha256", Role: CSK, Private: p256}
	b := Key{Name: "b", Algorithm: "ed25519", Role: CSK, Private: edwards}
	with := func(k Key, f func(*Key)) Key { f(&k); return k }
	ksk := with(a, func(k *Key) { k.Role = KSK })
	for _, tt := range []struct {
		keys []Key
		want string
	}{
		{nil, ""}, {[]Key{a}, ""}, {[]Key{a, b}, ""},
		{[]Key{ksk}, "the keys for ecdsap256sha256 do not sign everything"},
		{[]Key{a, with(a, func(k *Key) { k.Name = "c"; k.Role = ZSK })}, "keys a and c are the same"},
		{[]Key{a, with(b, func(k *Key) { k.PublishOnly = true })}, "the keys for ed25519 do not sign everything"},
		{[]Key{with(a, func(k *Key) { k.Algorithm = "rsasha256" })}, "key a: an RSA key must have the format PKCS #8"},
	} {
		err := CheckKeys(tt.keys)
		if got := ""; err == nil && tt.want != "" || err != nil && (tt.want == "" || !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("%v%s instead of %q", err, got, tt.want)
		}
	}
}

// TestFullStore: history makes room for what is new, but nothing else does.
func TestFullStore(t *testing.T) {
	defer func(old int64) { maxStored = old }(maxStored)
	maxStored = 5000
	s := store{t.TempDir()}
	add := func(zone string, size int) error {
		b := make([]byte, size/2)
		_, _ = rand.Read(b)
		text := hex.EncodeToString(b) // needs about half of it on the disk
		return s.add(Stored{"ns1", zone}, Version{SHA256: sum([]byte(text))}, text)
	}
	for i := range 20 {
		if err := add([]string{"a", "b"}[i%2], 1600); err != nil {
			t.Fatalf("version %d: %v", i, err)
		}
	}
	if n := s.size(); n > maxStored {
		t.Errorf("%d bytes", n)
	}
	for _, z := range []string{"a", "b"} {
		if _, _, err := s.read(Stored{"ns1", z}, 0); err != nil {
			t.Errorf("%s: %v", z, err)
		}
	}
	if err := add("c", 7500); !errors.Is(err, errNoSpace) {
		t.Error(err)
	}
	if l, _ := s.versions(Stored{"ns1", "a"}); len(l) == 0 {
		t.Error("contents in use made room")
	}
}

func TestStore(t *testing.T) {
	s, z := store{t.TempDir() + "/dns"}, Stored{"ns1", "0/25.2.0.192.in-addr.arpa"}
	if _, _, err := s.read(z, 0); !errors.Is(err, ErrNothing) {
		t.Error(err)
	}
	if err := s.remove(z); !errors.Is(err, ErrNothing) {
		t.Error(err)
	}
	for _, text := range []string{"a\n", "b\n", "c\n", "d\n", "e\n", "f\n"} {
		if err := s.add(z, Version{Time: time.Unix(1, 0).UTC(), User: "jo", SHA256: sum([]byte(text)), Size: 2}, text); err != nil {
			t.Fatal(err)
		}
	}
	l, files := s.versions(z)
	if len(l) != keep || l[0].User != "jo" || l[0].Size != 2 || !l[0].Time.Equal(time.Unix(1, 0)) {
		t.Errorf("%+v", l)
	}
	if _, text, err := s.read(z, 1); err != nil || text != "e\n" {
		t.Error(text, err)
	}
	// A file that is damaged does not hide the ones before.
	if err := os.WriteFile(files[0], []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, text, err := s.read(z, 0); err != nil || text != "e\n" {
		t.Error(text, err)
	}
	if got, err := s.all(); err != nil || len(got) != 1 || got[0] != z {
		t.Errorf("%+v", got)
	}
	if err := s.remove(z); err != nil {
		t.Error(err)
	}
	if got, err := s.all(); err != nil || len(got) != 0 {
		t.Errorf("%+v, %v", got, err)
	}
	if _, err := os.Stat(s.dir); err == nil {
		t.Error("the directory is still there")
	}
}

// TestHistoryHasWhatWasSent: changes of records do not push the last whole zone out.
func TestHistoryHasWhatWasSent(t *testing.T) {
	s, z := store{t.TempDir()}, Stored{"ns1", "example.net"}
	add := func(text string, edited ...string) {
		t.Helper()
		if err := s.add(z, Version{SHA256: sum([]byte(text)), Edited: edited}, text); err != nil {
			t.Fatal(err)
		}
	}
	add("before")
	add("sent")
	for i := range 2 * keep {
		add(fmt.Sprint(i), "www A")
	}
	l, _ := s.versions(z)
	if _, text, err := s.read(z, keep-1); len(l) != keep || text != "sent" || err != nil {
		t.Errorf("%d versions, the last one is %q, %v", len(l), text, err)
	}
	add("sent again")
	for i := range keep {
		add(fmt.Sprint("x", i), "www A")
	}
	if _, text, err := s.read(z, keep-1); text != "sent again" || err != nil {
		t.Errorf("%q, %v", text, err)
	}
}

// TestDamagedForBackup: whoever copies the contents hears about all that cannot be read.
func TestDamagedForBackup(t *testing.T) {
	needsKnot(t)
	m := &Manager{Contents: t.TempDir(), Temp: t.TempDir(), Log: slog.New(slog.DiscardHandler)}
	m.Configure([]Server{{Name: "ns1", Memory: 64, Zones: []Zone{{Name: "example.net"}}}})
	z := Stored{"ns1", "example.net"}
	put := func(text string) bool {
		t.Helper()
		_, changed, err := m.Put(t.Context(), z, "u", head+text)
		if err != nil {
			t.Fatal(err)
		}
		return changed
	}
	listed := func(want string) {
		t.Helper()
		if l, err := m.All(); err != nil || len(l) != 1 || l[0].SHA256 != want {
			t.Errorf("%+v, %v", l, err)
		}
	}
	put("a A 192.0.2.1\n")
	put("b A 192.0.2.2\n")
	listed(sum([]byte(head + "b A 192.0.2.2\n")))

	// It is damaged after it was listed. Whoever reads it sees another checksum, and the
	// next list knows.
	if err := os.WriteFile(m.store().files(z)[0], []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if text, err := m.Text(z, 0); err != nil || text != head+"a A 192.0.2.1\n" {
		t.Errorf("%q, %v", text, err)
	}
	listed("")
	if _, _, err := m.Edit(t.Context(), z, "u", SetRecords, Records{"x", "A"}, Values{Values: []string{"192.0.2.1"}}); !errors.Is(err, ErrOnlyEarlier) {
		t.Error(err)
	}
	// The version before is not the same as the damaged one.
	if !put("a A 192.0.2.1\n") {
		t.Error("the damaged contents stay")
	}
	listed(sum([]byte(head + "a A 192.0.2.1\n")))

	// A directory that is not one is the error that root can have, too.
	for _, dir := range []string{m.store().zoneDir(z), filepath.Join(m.Contents, "ns1"), m.Contents} {
		if err := errors.Join(os.Rename(dir, dir+"-away"), os.Symlink(filepath.Base(dir), dir)); err != nil {
			t.Fatal(err)
		}
		if l, err := m.All(); err == nil {
			t.Errorf("%s cannot be read, and there is no error but %+v", dir, l)
		}
		if err := errors.Join(os.Remove(dir), os.Rename(dir+"-away", dir)); err != nil {
			t.Fatal(err)
		}
	}
	m.Contents += "-missing"
	if l, err := m.All(); err != nil || len(l) != 0 {
		t.Errorf("%+v, %v", l, err)
	}
}
