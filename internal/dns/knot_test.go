package dns_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/routedbits/axion/internal/dns"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/platform"
	"github.com/routedbits/axion/internal/testutil"
)

const contents = `$TTL 300
@ SOA ns hostmaster 1 3600 600 86400 300
@ NS ns
ns A 192.0.2.53
www A 192.0.2.80
`

// The example of RFC 6605.
const private = "GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ="

var signer = dns.Key{Name: "k", Algorithm: "ecdsap256sha256", Role: dns.CSK, Private: private}

type router struct {
	*dns.Manager
	t    *testing.T
	root *platform.Root
	end  func()
}

var lastUser atomic.Uint32

// newRouter returns one with real servers, interfaces and files.
func newRouter(t *testing.T) *router {
	t.Helper()
	testutil.RequireNamespace(t)
	if _, err := exec.LookPath("knotd"); err != nil {
		t.Skip("needs Knot")
	}
	var users []syscall.Credential
	for range 2 {
		n := 60000 + lastUser.Add(1) // routers have nothing in common
		users = append(users, syscall.Credential{Uid: n, Gid: n})
	}
	if err := knowHost(); err != nil {
		t.Fatal(err)
	}
	// Names of sockets must be short, and Knot must get there.
	dir, err := os.MkdirTemp("", "dns")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	r := &router{t: t, root: &platform.Root{Servers: filepath.Join(dir, "run"), Stop: func() {}, Knots: users, Owner: &syscall.Credential{}}}
	r.Manager = &dns.Manager{Dir: r.root.Servers, Contents: filepath.Join(dir, "contents"), Temp: dir, Processes: r.root, Net: &own{},
		Log: slog.New(slog.NewTextHandler(t.Output(), nil)), ClockProblem: func() string { return "" }}
	r.start()
	t.Cleanup(func() {
		r.Configure(nil)
		r.until("everything is gone", func() bool {
			l, err := r.root.RunningDNS()
			return err == nil && len(l) == 0
		})
		r.end()
	})
	return r
}

// knowHost is for Knot, which looks up the name of the machine when it starts.
var knowHost = sync.OnceValue(func() error {
	name, err := os.Hostname()
	if err != nil {
		return err
	}
	f, err := os.OpenFile("/etc/hosts", os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "\n127.0.0.1 %s\n", name)
	return errors.Join(err, f.Close())
})

// own hides the interfaces of other routers, which would be removed as leftovers.
type own struct {
	netif.Kernel
	mu    sync.Mutex
	names []string
}

func (o *own) Create(name, kind string) error {
	o.mu.Lock()
	o.names = append(o.names, name)
	o.mu.Unlock()
	return o.Kernel.Create(name, kind)
}

func (o *own) Links() ([]netif.Link, error) {
	l, err := o.Kernel.Links()
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.DeleteFunc(l, func(l netif.Link) bool { return !slices.Contains(o.names, l.Name) }), err
}

func (r *router) start() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	m := r.Manager
	go func() { defer close(done); _ = m.Run(ctx) }()
	r.end = func() { cancel(); <-done }
}

// until waits for longer than the manager itself does for the largest zone with the slowest
// signatures. On a busy machine, signing takes a multiple of the usual time.
func (r *router) until(what string, f func() bool) {
	r.t.Helper()
	for deadline := time.Now().Add(3 * time.Minute); !f(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			r.t.Fatalf("not before the end of the test: %s, %+v", what, r.Status())
		}
	}
}

func (r *router) put(server, zone, text string) {
	r.t.Helper()
	if _, changed, err := r.Put(r.t.Context(), dns.Stored{Server: server, Zone: zone}, "jo", text); err != nil || !changed {
		r.t.Fatal(changed, err)
	}
}

func server(name, service string, zones ...dns.Zone) dns.Server {
	return dns.Server{Name: name, Service: []netip.Addr{netip.MustParseAddr(service)}, Memory: 64, ResponseRate: 1000, Zones: zones}
}

// resolve asks a server, and returns the addresses or what is wrong.
func resolve(address, name string) string {
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 1}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, err := q.Pack()
	if err != nil {
		return err.Error()
	}
	a, err := send(address, b)
	if err != nil {
		return "no answer"
	}
	var m dnsmessage.Message
	if err := m.Unpack(a); err != nil {
		return err.Error()
	}
	out := []string{strings.TrimPrefix(m.RCode.String(), "RCode")}
	for _, r := range m.Answers {
		if x, ok := r.Body.(*dnsmessage.AResource); ok {
			out = append(out, netip.AddrFrom4(x.A).String())
		}
	}
	return strings.Join(out, " ")
}

func send(address string, q []byte) ([]byte, error) {
	c, err := net.Dial("udp", net.JoinHostPort(address, "53"))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	b := make([]byte, 65535)
	n, err := c.Read(b)
	return b[:n], err
}

func (r *router) process() int { return r.processOf("") }

// processOf finds the one of a server, or of any. Other programs get the same directory
// before it starts.
func (r *router) processOf(server string) int {
	for _, dir := range globs("/proc/[0-9]*/cmdline") {
		if b, _ := os.ReadFile(dir); bytes.HasPrefix(b, []byte("/usr/sbin/knotd\x00")) && bytes.Contains(b, []byte(filepath.Join(r.Dir, server))) {
			n, _ := strconv.Atoi(strings.Split(dir, "/")[2])
			return n
		}
	}
	return 0
}

func globs(p string) []string { l, _ := filepath.Glob(p); return l }

func TestServer(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	const service = "192.0.2.53"
	z, reverse := dns.Zone{Name: "example.net", Keys: []dns.Key{signer}}, dns.Zone{Name: "0/25.2.0.192.in-addr.arpa"}
	announced := func() bool {
		_, err := net.InterfaceByName("dns-one")
		return err == nil
	}
	state := func() dns.ServerStatus { return r.Status().Servers[0] }

	r.Configure([]dns.Server{server("one", service, z, reverse)})
	r.until("waits for contents", func() bool { return state().State == dns.Waiting })
	if r.process() != 0 || len(globs(r.Dir+"/*")) > 0 {
		t.Error("something exists without contents")
	}
	if _, _, err := r.Put(t.Context(), dns.Stored{Server: "one", Zone: "example.org"}, "jo", contents); !errors.Is(err, dns.ErrUnknown) {
		t.Error(err)
	}
	r.put("one", "example.net", contents)
	r.until("answers", func() bool { return state().State == dns.Answering })
	time.Sleep(50 * time.Millisecond)
	if announced() || !strings.Contains(state().Problem, "all zones") {
		t.Errorf("announced without the contents of all zones: %+v", state())
	}
	r.put("one", reverse.Name, "@ 300 SOA a.example. b.example. 1 2 3 4 5\n@ 300 NS a.example.\n")
	r.until("is announced", func() bool { return state().Announced && resolve(service, "www.example.net.") == "Success 192.0.2.80" })
	if got := resolve(service, "www.example.org."); got != "Refused" {
		t.Errorf("another zone: %s", got)
	}
	if s := state(); !s.Zones[0].Loaded || time.Until(s.Zones[0].SignaturesUntil) < 13*24*time.Hour || s.Zones[0].Keys[0].Tag != 55648 {
		t.Errorf("%+v", s)
	}
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", r.process())); err != nil || !strings.Contains(string(b), "CapEff:\t0000000000000400") || strings.Contains(string(b), "Uid:\t0") {
		t.Errorf("rights: %s, %v", b, err)
	}
	// Knot must not replace what the daemon uses.
	for _, name := range append(globs(r.Dir+"/one"), globs(r.Dir+"/one/*")...) {
		if i, err := os.Stat(name); err != nil || i.Mode()&0o020 != 0 && filepath.Base(name) != "state" {
			t.Errorf("%s: %v, %v", name, i, err)
		}
	}

	// Contents with an error change nothing. The same again changes nothing either.
	if _, _, err := r.Put(t.Context(), dns.Stored{Server: "one", Zone: "example.net"}, "jo", contents+"x A 1.2.3\n"); err == nil || err.Error() != "line 6: invalid IPv4 address" {
		t.Error(err)
	}
	if _, changed, err := r.Put(t.Context(), dns.Stored{Server: "one", Zone: "example.net"}, "jo", contents); err != nil || changed {
		t.Error(changed, err)
	}
	if got := resolve(service, "www.example.net."); got != "Success 192.0.2.80" {
		t.Error(got)
	}
	pid := r.process()
	r.put("one", "example.net", strings.ReplaceAll(contents, "192.0.2.80", "192.0.2.81"))
	r.until("has the new contents", func() bool {
		return resolve(service, "www.example.net.") == "Success 192.0.2.81" && state().Zones[0].Loaded
	})
	if _, _, err := r.Rollback(t.Context(), dns.Stored{Server: "one", Zone: "example.net"}, 1, "jo"); err != nil {
		t.Fatal(err)
	}
	r.until("has the old contents", func() bool { return resolve(service, "www.example.net.") == "Success 192.0.2.80" })
	if l, err := r.History(dns.Stored{Server: "one", Zone: "example.net"}); err != nil || len(l) != 3 || l[0].SHA256 != l[2].SHA256 {
		t.Errorf("%+v, %v", l, err)
	}

	// Another daemon takes over what is there.
	r.ClockProblem = func() string { return "the clock is wrong" }
	r.replaceDaemon(server("one", service, z, reverse))
	r.until("is taken over", func() bool { return state().Announced && state().Zones[0].Loaded })
	if r.process() != pid || state().Failures != 0 {
		t.Error("the server was restarted")
	}

	// If it ends, the address goes away until it has worked for a while. It cannot sign
	// without the time.
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	r.until("is withdrawn", func() bool { return !announced() })
	r.until("waits for the clock", func() bool { return state().State == dns.Waiting && state().Problem == "the clock is wrong" })
	z.Keys = nil
	r.Configure([]dns.Server{server("one", service, z, reverse)})
	r.until("answers again", func() bool { return state().State == dns.Answering })
	if announced() {
		t.Error("announced at once after a failure")
	}

	// Nothing stays but the contents.
	r.Configure(nil)
	r.until("is gone", func() bool { return r.process() == 0 && !announced() && len(globs(r.Dir)) == 0 })
	if s := r.Status(); len(s.Servers) != 0 || len(s.Unused) != 2 {
		t.Errorf("%+v", s)
	}
	for _, u := range r.Status().Unused {
		if err := r.Forget(u); err != nil {
			t.Error(err)
		}
	}
	if len(globs(r.Contents)) > 0 {
		t.Error("contents are still there")
	}
}

// TestSameZoneOnTwoRouters lets a resolver validate answers of one router with the keys
// that another one sends.
func TestSameZoneOnTwoRouters(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("delv"); err != nil {
		t.Skip("needs delv")
	}
	// The second key is published for a change to it.
	next := dns.Key{Name: "next", Algorithm: "ecdsap256sha256", Role: dns.CSK, PublishOnly: true, Private: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}
	zones := []dns.Zone{{Name: "example.net", Keys: []dns.Key{signer, next}}, {Name: "example.org", Keys: []dns.Key{{Name: "rsa", Algorithm: "rsasha256", Role: dns.CSK, Private: rsaKey(t)}}, NSEC3: true}}
	addresses := []string{"192.0.2.61", "192.0.2.62"}
	var ds []string
	for i, a := range addresses {
		name := []string{"first", "second"}[i]
		r := newRouter(t)
		r.Configure([]dns.Server{server(name, a, zones...)})
		r.until("is configured", func() bool { return len(r.Status().Servers) == 1 })
		for _, z := range zones {
			r.put(r.Status().Servers[0].Name, z.Name, contents)
		}
		r.until("is announced", func() bool { return r.Status().Servers[0].Announced })
		ds = ds[:0]
		for _, z := range r.Status().Servers[0].Zones {
			if k := z.Keys[len(z.Keys)-1]; z.Name == "example.net" && k.Signs {
				t.Errorf("%+v", k)
			}
			f := strings.Fields(z.Keys[0].DS)
			ds = append(ds, fmt.Sprintf("%s static-ds %s %s %s %q;", f[0], f[3], f[4], f[5], f[6]))
		}
	}
	anchors := filepath.Join(t.TempDir(), "anchors")
	if err := os.WriteFile(anchors, []byte("trust-anchors { "+strings.Join(ds, " ")+" };"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, keys := range addresses {
		for _, rest := range addresses {
			port := mix(t, keys, rest)
			for _, z := range zones {
				for name, want := range map[string]string{"www." + z.Name: "; fully validated", "none." + z.Name: "; negative response, fully validated"} {
					out, err := exec.Command("delv", "@127.0.0.1", "-p", port, "-a", anchors, "+root="+z.Name, name, "A").CombinedOutput()
					if err != nil || !slices.Contains(strings.Split(string(out), "\n"), want) {
						t.Errorf("keys from %s, %s from %s: %v\n%s", keys, name, rest, err, out)
					}
				}
			}
		}
	}
}

func rsaKey(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	s, err := dns.ParsePrivate(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b})))
	if err != nil || s != base64.StdEncoding.EncodeToString(b) {
		t.Fatal(s, err)
	}
	return s
}

// mix is a server that gets keys from one server and everything else from another.
func mix(t *testing.T, keys, rest string) (port string) {
	t.Helper()
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, from, err := l.ReadFrom(b)
			if err != nil {
				return
			}
			i := 12 // behind the name, there is the type
			for i < n && b[i] != 0 {
				i += int(b[i]) + 1
			}
			to := rest
			if i+3 <= n && binary.BigEndian.Uint16(b[i+1:]) == 48 {
				to = keys
			}
			if a, err := send(to, b[:n]); err == nil {
				_, _ = l.WriteTo(a, from)
			}
		}
	}()
	_, port, _ = net.SplitHostPort(l.LocalAddr().String())
	return port
}

// TestEmergency changes a record on the router, until the whole zone comes again.
func TestEmergency(t *testing.T) {
	t.Parallel()
	r := newRouter(t)
	const service = "192.0.2.84"
	saved := atomic.Int32{}
	r.Saved = func() { saved.Add(1) }
	r.Configure([]dns.Server{server("sos", service, dns.Zone{Name: "example.net", Keys: []dns.Key{signer}})})
	z := dns.Stored{Server: "sos", Zone: "example.net"}
	www := dns.Records{Name: "www", Type: "A"}
	if _, _, err := r.Edit(t.Context(), z, "jo", dns.SetRecords, www, dns.Values{Values: []string{"192.0.2.9"}}); !errors.Is(err, dns.ErrNothing) {
		t.Error(err)
	}
	r.put("sos", "example.net", contents)
	answers := func(want string) {
		t.Helper()
		r.until("answers "+want, func() bool { return resolve(service, "www.example.net.") == want })
	}
	answers("Success 192.0.2.80")
	edited := func(want ...string) {
		t.Helper()
		if v := r.Status().Servers[0].Zones[0].Contents; !slices.Equal(v.Edited, want) {
			t.Errorf("edited: %q", v.Edited)
		}
	}
	v, changed, err := r.Edit(t.Context(), z, "jo", dns.SetRecords, www, dns.Values{Values: []string{"192.0.2.9"}})
	if err != nil || !changed || v.User != "jo" {
		t.Fatal(v, changed, err)
	}
	answers("Success 192.0.2.9")
	edited("www.example.net. A")

	// The same checks as for a whole zone.
	for value, want := range map[string]string{"192.0.2": "invalid IPv4 address", "192.0.2.1 x": ""} {
		if _, _, err := r.Edit(t.Context(), z, "jo", dns.SetRecords, www, dns.Values{Values: []string{value}}); err == nil || want != "" && err.Error() != want {
			t.Errorf("%s: %v", value, err)
		}
	}
	if _, _, err := r.Edit(t.Context(), z, "jo", dns.DeleteRecords, dns.Records{Name: "@", Type: "SOA"}, dns.Values{}); err == nil {
		t.Error("the SOA record can be deleted")
	}
	if _, _, err := r.Edit(t.Context(), z, "jo", dns.DeleteRecords, dns.Records{Name: "ns", Type: "A"}, dns.Values{}); err == nil || !strings.Contains(err.Error(), "glue") {
		t.Error(err)
	}
	edited("www.example.net. A")

	// The contents before are those that were sent, and the ones after them are not.
	if _, _, err := r.Rollback(t.Context(), z, 1, "jo"); err != nil {
		t.Fatal(err)
	}
	edited()
	if _, _, err := r.Rollback(t.Context(), z, 1, "jo"); err != nil {
		t.Fatal(err)
	}
	edited("www.example.net. A")

	// Whoever sends the whole zone decides, even if it is the same as now.
	now, err := r.Text(z, 0)
	if err != nil {
		t.Fatal(err)
	}
	r.put("sos", "example.net", now)
	edited()
	r.put("sos", "example.net", contents)
	answers("Success 192.0.2.80")
	if n := saved.Load(); n != 6 {
		t.Errorf("told %d times", n)
	}
}
