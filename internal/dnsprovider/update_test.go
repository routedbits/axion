package dnsprovider

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/routedbits/axion/test/fuzz"
	"golang.org/x/net/dns/dnsmessage"
)

const secret = "GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ="

const zoneText = `$TTL 300
@ SOA ns hostmaster 1 3600 600 86400 300
@ NS ns
ns A 192.0.2.53
www A 192.0.2.80
*.home A 192.0.2.99
alias CNAME www
sub NS ns.sub
ns.sub A 192.0.2.54
`

// knot starts a DNS server for example.net and returns where it listens.
func knot(t *testing.T) *net.TCPAddr {
	t.Helper()
	if _, err := exec.LookPath("knotd"); err != nil {
		t.Skip("needs Knot")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	at := l.Addr().(*net.TCPAddr)
	_ = l.Close()
	dir := t.TempDir()
	var keys, ids strings.Builder
	for _, a := range Algorithms {
		fmt.Fprintf(&keys, "  - id: %s\n    algorithm: %s\n    secret: %s\n", a, a, secret)
		fmt.Fprintf(&ids, "%s, ", a)
	}
	config := fmt.Sprintf(`server:
    rundir: %s
    listen: 127.0.0.1@%d
database:
    storage: %s
key:
%s  - id: reader
    algorithm: hmac-sha256
    secret: %s
acl:
  - id: change
    key: [%s]
    action: update
zone:
  - domain: example.net
    file: %s/zone
    acl: change
    zonefile-sync: -1
    journal-content: none
`, dir, at.Port, dir, keys.String(), secret, strings.TrimSuffix(ids.String(), ", "), dir)
	for name, text := range map[string]string{"zone": zoneText, "knot.conf": config} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("knotd", "-c", filepath.Join(dir, "knot.conf"))
	cmd.Stdout, cmd.Stderr = t.Output(), t.Output()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return at
}

func at(a *net.TCPAddr, algorithm string) Updates {
	return Updates{Server: Server{Host: a.IP.String(), Port: a.Port, Key: algorithm, Algorithm: algorithm, Secret: secret}, Dial: (&net.Dialer{}).DialContext}
}

func ready(t *testing.T, u Updates, name string) Zone {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		z, err := u.Zone(t.Context(), name)
		if err == nil {
			return z
		}
		if time.Now().After(end) {
			t.Fatal(err)
		}
	}
}

func wantError(t *testing.T, err error, text string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), text) {
		t.Errorf("error %v, want %q", err, text)
	}
	if err != nil && strings.Contains(err.Error(), secret) {
		t.Error("the error has the secret")
	}
}

func TestUpdates(t *testing.T) {
	server := knot(t)
	for _, algorithm := range Algorithms {
		u := at(server, algorithm)
		name := "r1.home.example.net" // below a name with *
		z := ready(t, u, name)
		if z.ID != "example.net" || !slices.Equal(z.NameServers, []string{"ns.example.net"}) {
			t.Fatalf("zone %+v", z)
		}
		list := func() string {
			t.Helper()
			l, err := u.List(t.Context(), z, name)
			if err != nil {
				t.Fatal(err)
			}
			return fmt.Sprintf("%+v", l)
		}
		if got := list(); got != "[]" {
			t.Errorf("%s: %s exists: %s", algorithm, name, got)
		}
		r := Record{Type: "A", Name: name, Content: "192.0.2.1", TTL: 60, Comment: "axion r1"}
		var err error
		if r.ID, err = u.Create(t.Context(), z, r); err != nil {
			t.Fatal(err)
		}
		six := Record{Type: "AAAA", Name: name, Content: "2001:db8::1", TTL: 60, Comment: "axion r2"}
		if six.ID, err = u.Create(t.Context(), z, six); err != nil {
			t.Fatal(err)
		}
		if got, want := list(), fmt.Sprintf("%+v", []Record{r, six}); got != want {
			t.Errorf("got %s\nwant %s", got, want)
		}
		if _, err := u.Create(t.Context(), z, Record{Type: "A", Name: name, Content: "192.0.2.9", TTL: 60}); err == nil {
			t.Error("added an address to those of somebody else")
		}

		// A new address and a new owner.
		r.Content, r.TTL, r.Comment = "192.0.2.2", 300, "axion r3"
		if err := u.Update(t.Context(), z, r); err != nil {
			t.Fatal(err)
		}
		r.ID = id(r)
		if got, want := list(), fmt.Sprintf("%+v", []Record{r, six}); got != want {
			t.Errorf("got %s\nwant %s", got, want)
		}
		for _, x := range []string{r.ID, six.ID} {
			if err := u.Delete(t.Context(), z, x); err != nil {
				t.Fatal(err)
			}
		}
		if got := list(); got != "[]" {
			t.Errorf("left %s", got)
		}
		if got := Texts(t, u, name); got != "" {
			t.Errorf("left %q", got)
		}
	}
}

// TestUpdateLeavesOthers: what somebody else has changed meanwhile, and their texts.
func TestUpdateLeavesOthers(t *testing.T) {
	u := at(knot(t), "hmac-sha256")
	const name = "r1.example.net"
	z := ready(t, u, name)
	const spf, text = `"v=spf1 -all"`, `"axion is a router of class A"`
	for _, x := range []string{spf, text} {
		if err := Nsupdate(t, u, "add "+name+" 3600 TXT "+x); err != nil {
			t.Fatal(err)
		}
	}
	r := Record{Type: "A", Name: name, Content: "192.0.2.1", TTL: 60, Comment: "axion r1"}
	var err error
	if r.ID, err = u.Create(t.Context(), z, r); err != nil {
		t.Fatal(err)
	}
	if got := Texts(t, u, name); got != "axion is a router of class A, axion r1 A 192.0.2.1, v=spf1 -all" {
		t.Errorf("texts %q", got)
	}
	if l, err := u.lookup(t.Context(), name, dnsmessage.TypeTXT); err != nil || l[0].Header.TTL != 3600 {
		t.Errorf("TTL of texts: %v, %v", l, err)
	}
	if err := Nsupdate(t, u, "del "+name+" A\nadd "+name+" 60 A 192.0.2.7"); err != nil {
		t.Fatal(err)
	}
	r.Content = "192.0.2.2"
	wantError(t, u.Update(t.Context(), z, r), "somebody else has just changed it")
	r.ID = "A " + name + " 192.0.2.7"
	if err := Nsupdate(t, u, "add "+name+" 60 A 192.0.2.8"); err != nil {
		t.Fatal(err)
	}
	demand, err := fromID(r.ID)
	if err != nil {
		t.Fatal(err)
	}
	wantError(t, u.must(t.Context(), z, name, []dnsmessage.Resource{demand}, nil), "somebody else has just changed it")
}

// TestUpdateTTL: a problem in the middle leaves the address in place, or that of somebody else.
func TestUpdateTTL(t *testing.T) {
	u := at(knot(t), "hmac-sha256")
	const name = "r1.example.net"
	z := ready(t, u, name)
	r := Record{Type: "A", Name: name, Content: "192.0.2.1", TTL: 60, Comment: "axion r1"}
	var err error
	if r.ID, err = u.Create(t.Context(), z, r); err != nil {
		t.Fatal(err)
	}
	r.TTL = 120
	change := func(at6th func() error) error {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		x, n := u, 0
		x.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			if n++; n == 6 { // to add the address again
				if err := at6th(); err != nil {
					cancel() // as if the router stops
					return nil, err
				}
			}
			return u.Dial(ctx, network, address)
		}
		return x.Update(ctx, z, r)
	}
	show := func() (out []string) {
		l, err := u.List(t.Context(), z, name)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range l {
			out = append(out, fmt.Sprintf("%s %d %s", x.Content, x.TTL, x.Comment))
		}
		return out
	}
	wantError(t, change(func() error { return net.ErrClosed }), net.ErrClosed.Error())
	if got := show(); !slices.Equal(got, []string{"192.0.2.1 60 axion r1"}) {
		t.Errorf("after an error: %q", got)
	}
	wantError(t, change(func() error { return Nsupdate(t, u, "add "+name+" 60 A 192.0.2.7") }), "there are other records")
	if got := show(); !slices.Equal(got, []string{"192.0.2.7 60 "}) {
		t.Errorf("after a change of somebody else: %q", got)
	}
}

// TestUpdateTexts: certificates need several of the same name, and others stay.
func TestUpdateTexts(t *testing.T) {
	u := at(knot(t), "hmac-sha256")
	const name = "_acme-challenge.r1.example.net"
	z := ready(t, u, name)
	texts := func() (out []string) {
		l, err := u.lookup(t.Context(), name, dnsmessage.TypeTXT)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range l {
			out = append(out, r.Body.(*dnsmessage.TXTResource).TXT...)
		}
		slices.Sort(out)
		return out
	}
	var ids []string
	for _, v := range []string{"one", "two"} {
		i, err := u.Create(t.Context(), z, Record{Type: "TXT", Name: name, Content: `"` + v + `"`, TTL: 60})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, i)
	}
	if got := texts(); !slices.Equal(got, []string{"one", "two"}) {
		t.Errorf("texts %q", got)
	}
	if err := u.Delete(t.Context(), z, ids[0]); err != nil {
		t.Fatal(err)
	}
	if got := texts(); !slices.Equal(got, []string{"two"}) {
		t.Errorf("texts %q", got)
	}
}

func TestUpdateProblems(t *testing.T) {
	server := knot(t)
	u := at(server, "hmac-sha256")
	z := ready(t, u, "www.example.net")
	r := Record{Type: "A", Name: "alias.example.net", Content: "192.0.2.1", TTL: 60}
	_, err := u.Create(t.Context(), z, r)
	wantError(t, err, "such as a CNAME")
	_, err = u.Zone(t.Context(), "r1.example.org")
	wantError(t, err, "refuses the request, either for this domain")
	_, err = u.Zone(t.Context(), "_acme-challenge.r1.sub.example.net")
	wantError(t, err, "other servers are responsible")
	_, err = u.Zone(t.Context(), "net")
	wantError(t, err, "")
	_, err = u.List(t.Context(), z, "r1.sub.example.net")
	wantError(t, err, "does not serve r1.sub.example.net")
	wantError(t, u.Delete(t.Context(), z, "nonsense"), "no such record")

	r.Name = "r1.example.net"
	x := u
	x.Key = "reader"
	_, err = x.Create(t.Context(), z, r)
	wantError(t, err, "does not accept the key reader")
	x.Key = "nobody"
	_, err = x.Zone(t.Context(), r.Name)
	wantError(t, err, "does not accept the key nobody")
	x = u
	x.Secret = "QUJDREVGR0hJSktMTU5PUA=="
	_, err = x.Zone(t.Context(), r.Name)
	wantError(t, err, "has another secret")
	x = u
	x.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }
	_, err = x.Zone(t.Context(), r.Name)
	wantError(t, err, net.ErrClosed.Error())
}

// TestForgedAnswers: nobody on the way can change or make up an answer.
func TestForgedAnswers(t *testing.T) {
	server := knot(t)
	u := at(server, "hmac-sha256")
	ready(t, u, "www.example.net")
	var change atomic.Pointer[func([]byte) []byte]
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	message := func(c net.Conn) []byte {
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return nil
		}
		b := make([]byte, binary.BigEndian.Uint16(size[:]))
		_, _ = io.ReadFull(c, b)
		return b
	}
	send := func(c net.Conn, b []byte) { _, _ = c.Write(appendSized(nil, b)) }
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			b := message(c)
			if s, err := net.Dial("tcp", server.String()); err == nil {
				send(s, b)
				send(c, (*change.Load())(message(s)))
				_ = s.Close()
			}
			_ = c.Close()
		}
	}()
	u.Port = l.Addr().(*net.TCPAddr).Port
	var first []byte
	for _, x := range []struct {
		name, err string
		f         func([]byte) []byte
	}{
		{"nothing", "", func(b []byte) []byte { first = slices.Clone(b); return b }},
		{"an old answer", "signature of the answer is wrong", func([]byte) []byte { return first }},
		{"the code", "signature of the answer is wrong", func(b []byte) []byte { b[3] ^= 5; return b }},
		{"the signature", "signature of the answer is wrong", func(b []byte) []byte { b[len(b)-8] ^= 1; return b }},
		{"no signature", "not signed", func(b []byte) []byte { b[11] = 0; return b }},
		{"refused", "code 2", func(b []byte) []byte { b[11], b[3] = 0, 2; return b[:headerSize] }},
		{"short", "unreadable", func(b []byte) []byte { return b[:5] }},
		{"cut", "", func(b []byte) []byte { return b[:len(b)-1] }},
	} {
		change.Store(&x.f)
		_, err := u.ask(t.Context(), "www.example.net", dnsmessage.TypeA)
		if x.name == "nothing" {
			if err != nil {
				t.Fatal(err)
			}
			continue
		}
		t.Log(x.name)
		wantError(t, err, x.err)
	}
}

func TestClocks(t *testing.T) {
	s := Server{Key: "k", Algorithm: "hmac-sha256", Secret: secret}
	now := time.Unix(1_800_000_000, 0)
	question := make([]byte, headerSize)
	asked, err := newSigner(s)
	if err != nil {
		t.Fatal(err)
	}
	asked.sign(question, now)
	answer := func(t0 tsig) []byte {
		t0.mac = asked.sum(appendSized(nil, asked.mac), question, t0)
		data := appendSized(appendTime(slices.Clone(asked.algo), t0.time, t0.skew), t0.mac)
		data = append(data, 0, 0, 0, byte(t0.code))
		data = appendSized(data, t0.other)
		out := append(slices.Concat(question, asked.key), 0, typeTSIG, 0, classAny, 0, 0, 0, 0)
		out[11] = 1
		return appendSized(out, data)
	}
	at := uint64(now.Unix())
	if _, err := asked.verify(answer(tsig{time: at, skew: 300}), now); err != nil {
		t.Error(err)
	}
	_, err = asked.verify(answer(tsig{time: at, skew: 300, code: badTime, other: make([]byte, 6)}), now)
	wantError(t, err, "its clock")
	_, err = asked.verify(answer(tsig{time: at - 1000, skew: 300}), now)
	wantError(t, err, "another time")
	_, err = asked.verify(answer(tsig{time: at, skew: 300, code: 99}), now)
	wantError(t, err, "code 99")
}

func TestParseSecret(t *testing.T) {
	if s, err := ParseSecret(secret); err != nil || s != secret {
		t.Error(s, err)
	}
	for _, s := range []string{"", "c2hvcnQ=", "not base64!"} {
		if _, err := ParseSecret(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func FuzzVerify(f *testing.F) {
	s, err := newSigner(Server{Key: "k", Algorithm: "hmac-sha256", Secret: secret})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(s.sign(make([]byte, headerSize), time.Unix(1_800_000_000, 0)))
	f.Fuzz(func(t *testing.T, b []byte) {
		fuzz.Limit(t)
		if out, err := s.verify(b, time.Unix(1_800_000_000, 0)); err == nil {
			t.Errorf("accepted %x as %x", b, out)
		}
	})
}
