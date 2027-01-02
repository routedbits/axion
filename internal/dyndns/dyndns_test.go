package dyndns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/dnsprovider"
	"github.com/routedbits/axion/internal/netif"
)

// provider has the records of example.net.
type provider struct {
	mu      sync.Mutex
	records []dnsprovider.Record
	next    int
	changes int
	err     error
}

func (p *provider) Zone(context.Context, string) (dnsprovider.Zone, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return dnsprovider.Zone{ID: "z"}, p.err
}

func (p *provider) List(_ context.Context, _ dnsprovider.Zone, name string) (out []dnsprovider.Record, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, r := range p.records {
		if r.Name == name {
			out = append(out, r)
		}
	}
	return out, nil
}

func (p *provider) Create(_ context.Context, _ dnsprovider.Zone, r dnsprovider.Record) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next++
	p.changes++
	r.ID = fmt.Sprint("new", p.next)
	if p.same(r) {
		return "", errIdentical
	}
	p.records = append(p.records, r)
	return r.ID, nil
}

func (p *provider) Update(_ context.Context, _ dnsprovider.Zone, r dnsprovider.Record) error {
	p.mu.Lock()
	same := p.same(r)
	p.mu.Unlock()
	if same {
		return errIdentical
	}
	return p.change(r.ID, func(i int) {
		if r.Proxied == nil {
			r.Proxied = p.records[i].Proxied
		}
		p.records[i] = r
	})
}

var errIdentical = errors.New("an identical record already exists")

func (p *provider) same(r dnsprovider.Record) bool {
	return slices.ContainsFunc(p.records, func(o dnsprovider.Record) bool {
		return o.ID != r.ID && o.Type == r.Type && o.Name == r.Name && o.Content == r.Content
	})
}

func (p *provider) Delete(_ context.Context, _ dnsprovider.Zone, id string) error {
	return p.change(id, func(i int) { p.records = slices.Delete(p.records, i, i+1) })
}

func (p *provider) change(id string, f func(i int)) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	i := slices.IndexFunc(p.records, func(r dnsprovider.Record) bool { return r.ID == id })
	if i < 0 {
		return errors.New("no such record")
	}
	p.changes++
	f(i)
	return nil
}

func (p *provider) text() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var l []string
	for _, r := range p.records {
		l = append(l, r.Name+" "+r.Type+" "+r.Content)
	}
	slices.Sort(l)
	return strings.Join(l, ", ")
}

type rig struct {
	*Manager
	*provider
	mu        sync.Mutex
	addresses []netif.Lasting
	changed   func()
	fail      context.CancelCauseFunc
	watching  int
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{provider: &provider{}}
	r.Manager = &Manager{
		Log: slog.New(slog.DiscardHandler), settle: time.Millisecond, rewatch: time.Millisecond,
		Addresses: func(string) ([]netif.Lasting, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			return slices.Clone(r.addresses), nil
		},
		Watch: func(ctx context.Context, changed func()) error {
			ctx, fail := context.WithCancelCause(ctx)
			r.mu.Lock()
			r.changed, r.fail = changed, fail
			r.watching++
			r.mu.Unlock()
			changed()
			<-ctx.Done()
			r.mu.Lock()
			r.watching--
			r.mu.Unlock()
			return context.Cause(ctx)
		},
		Records: func(a dnsprovider.Access) dnsprovider.Records {
			if a.Token != "token" {
				t.Errorf("access %+v", a)
			}
			return r.provider
		},
	}
	go r.Run(t.Context())
	return r
}

func (r *rig) watchers() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.watching
}

// have gives the interface other addresses, static or with their age and when they
// were renewed.
func (r *rig) have(l ...string) {
	r.mu.Lock()
	r.addresses = nil
	for _, a := range l {
		f := strings.Fields(a)
		x := netif.Lasting{Addr: netip.MustParseAddr(f[0]), Static: len(f) == 1}
		if !x.Static {
			x.Age, _ = time.ParseDuration(f[1])
			x.Renewed, _ = time.ParseDuration(f[2])
		}
		r.addresses = append(r.addresses, x)
	}
	changed := r.changed
	r.mu.Unlock()
	if changed != nil {
		changed()
	}
}

func (r *rig) wait(t *testing.T, records string, ok func(Status) bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(2 * time.Millisecond) {
		l := r.Status()
		if len(l) == 1 && r.text() == records && ok(l[0]) {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("records: %s\nwant: %s\nstatus: %+v", r.text(), records, l)
		}
	}
}

func good(s Status) bool { return s.Error == "" && len(s.Addresses) > 0 }

func failed(why string) func(Status) bool {
	return func(s Status) bool { return strings.Contains(s.Error, why) && !s.NextAttempt.IsZero() }
}

func edge() Name {
	return Name{Name: "edge1.example.net", Access: dnsprovider.Access{Token: "token"}, Interface: "eth0", IPv4: true, IPv6: true, TTL: 60, Owner: "r1"}
}

func TestFollowsTheAddresses(t *testing.T) {
	r := newRig(t)
	r.records = []dnsprovider.Record{{ID: "x", Type: "A", Name: "www.example.net", Content: "198.51.100.1"}, {ID: "y", Type: "TXT", Name: "edge1.example.net", Content: "hello"}}
	const others = ", edge1.example.net TXT hello, www.example.net A 198.51.100.1"
	r.have("10.0.0.1", "100.64.0.1", "192.0.0.2", "198.18.0.1", "192.0.2.1", "192.0.2.2", "fd00::1", "fe80::1", "2001:db8::1")
	r.Configure([]Name{edge()})
	r.wait(t, "edge1.example.net A 192.0.2.1, edge1.example.net AAAA 2001:db8::1"+others, good)

	// The order means nothing while an address is still there.
	r.have("192.0.2.2", "192.0.2.1", "2001:db8::1")
	r.have("192.0.2.2", "192.0.2.1", "2001:db8::2")
	r.wait(t, "edge1.example.net A 192.0.2.1, edge1.example.net AAAA 2001:db8::2"+others, good)

	// Without an address the record stays.
	r.have("192.0.2.9")
	r.wait(t, "edge1.example.net A 192.0.2.9, edge1.example.net AAAA 2001:db8::2"+others, good)
	r.have()
	r.wait(t, "edge1.example.net A 192.0.2.9, edge1.example.net AAAA 2001:db8::2"+others, failed("eth0 has no address"))
	before := r.changes
	r.have("192.0.2.9", "2001:db8::2")
	r.wait(t, "edge1.example.net A 192.0.2.9, edge1.example.net AAAA 2001:db8::2"+others, good)
	if r.changes != before {
		t.Error("changed something without need")
	}

	r.Configure(nil)
	for end := time.Now().Add(5 * time.Second); r.watchers() > 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("still watches the addresses")
		}
	}
	if len(r.Status()) != 0 || !strings.Contains(r.text(), "edge1.example.net A") {
		t.Errorf("%+v, %s", r.Status(), r.text())
	}
}

// TestKeepsWhatIsPublished: a restart must not move a name to another address.
func TestKeepsWhatIsPublished(t *testing.T) {
	r := newRig(t)
	r.records = []dnsprovider.Record{{ID: "x", Type: "A", Name: "edge1.example.net", Content: "192.0.2.1", TTL: 1, Comment: "axion r1", Proxied: new(true)}}
	r.have("192.0.2.2", "192.0.2.1")
	r.Configure([]Name{edge()})
	r.wait(t, "edge1.example.net A 192.0.2.1", good)
	if r.changes > 0 {
		t.Error("changed something without need")
	}
}

// TestFirstAttemptFails, as it does when the line is not up yet after a start.
func TestFirstAttemptFails(t *testing.T) {
	r := newRig(t)
	r.records = []dnsprovider.Record{{ID: "x", Type: "A", Name: "edge1.example.net", Content: "192.0.2.1", TTL: 60, Comment: "axion r1"}}
	r.err = errors.New("network is unreachable")
	r.have("192.0.2.2", "192.0.2.1")
	r.Configure([]Name{edge()})
	r.wait(t, "edge1.example.net A 192.0.2.1", failed("unreachable"))
	r.again(nil)
	r.wait(t, "edge1.example.net A 192.0.2.1", good)
}

func (r *rig) changed20(t *testing.T, a, b []string) int {
	t.Helper()
	r.provider.mu.Lock()
	before := r.changes
	r.provider.mu.Unlock()
	for range 20 {
		r.have(a...)
		time.Sleep(3 * time.Millisecond)
		r.have(b...)
		time.Sleep(3 * time.Millisecond)
	}
	r.provider.mu.Lock()
	defer r.provider.mu.Unlock()
	return r.changes - before
}

// TestNewPrefix: the old address stays for days if nobody withdraws it, but nothing arrives.
func TestNewPrefix(t *testing.T) {
	const first, second = "edge1.example.net AAAA 2001:db8:1::1", "edge1.example.net AAAA 2001:db8:2::1"
	r := newRig(t)
	r.have("2001:db8:1::1 100h 1m")
	r.Configure([]Name{edge()})
	r.wait(t, first, good)
	// Both are renewed, by turns and maybe only twice a day.
	if n := r.changed20(t, []string{"2001:db8:2::1 90h 1m", "2001:db8:1::1 100h 11h"}, []string{"2001:db8:1::1 100h 1m", "2001:db8:2::1 90h 11h"}); n != 0 {
		t.Errorf("%d changes", n)
	}
	r.have("2001:db8:2::1 1h 1m", "2001:db8:1::1 100h 90m")
	time.Sleep(10 * time.Millisecond)
	r.wait(t, first, good)
	r.have("2001:db8:2::1 2h 1m", "2001:db8:1::1 101h 150m")
	r.wait(t, second, good)
	if n := r.changed20(t, []string{"2001:db8:2::1 2h 1m", "2001:db8:1::1 101h 150m"}, []string{"2001:db8:1::1 101h 1m", "2001:db8:2::1 50h 50h"}); n != 0 {
		t.Errorf("%d changes", n)
	}
	// Static ones do not become old.
	r.have("2001:db8:1::1")
	r.wait(t, first, good)
	r.have("2001:db8:2::1", "2001:db8:1::1")
	time.Sleep(10 * time.Millisecond)
	r.wait(t, first, good)
}

// TestWantsTheBest: also if that does not work at once, but not for ever.
func TestWantsTheBest(t *testing.T) {
	const first, second = "edge1.example.net AAAA 2001:db8:1::1", "edge1.example.net AAAA 2001:db8:2::1"
	r := newRig(t)
	r.have("2001:db8:1::1")
	r.Configure([]Name{edge()})
	r.wait(t, first, good)
	r.have("2001:db8:2::1", "2001:db8:1::1")
	r.provider.mu.Lock()
	r.err = errors.New("network is unreachable")
	r.provider.mu.Unlock()
	if err := r.Manager.Update("edge1.example.net", false); err != nil {
		t.Fatal(err)
	}
	r.wait(t, first, failed("unreachable"))
	r.have("2001:db8:1::1", "2001:db8:2::1")
	r.again(nil)
	r.wait(t, second, good)

	// A lasting error with the other family.
	r.provider.mu.Lock()
	r.records = append(r.records, dnsprovider.Record{ID: "x", Type: "A", Name: "edge1.example.net", Content: "198.51.100.1"})
	r.provider.mu.Unlock()
	a, b := []string{"192.0.2.1", "2001:db8:1::1", "2001:db8:2::1"}, []string{"192.0.2.1", "2001:db8:2::1", "2001:db8:1::1"}
	r.have(b...)
	if err := r.Manager.Update("edge1.example.net", false); err != nil {
		t.Fatal(err)
	}
	r.wait(t, "edge1.example.net A 198.51.100.1, "+second, failed("is not from this router"))
	if n := r.changed20(t, a, b); n != 0 {
		t.Errorf("%d changes", n)
	}
}

// TestPublicFirst: private addresses are only for names that have no other ones.
func TestPublicFirst(t *testing.T) {
	r := newRig(t)
	n := edge()
	n.Private = true
	r.have("10.0.0.1")
	r.Configure([]Name{n})
	r.wait(t, "edge1.example.net A 10.0.0.1", good)
	r.have("10.0.0.1", "192.0.2.1 1m 1m")
	r.wait(t, "edge1.example.net A 192.0.2.1", good)
	r.have("10.0.0.2", "192.0.2.1 50h 50h")
	time.Sleep(10 * time.Millisecond)
	r.wait(t, "edge1.example.net A 192.0.2.1", good)
}

// again lets the next attempt start now.
func (r *rig) again(err error) {
	r.provider.mu.Lock()
	r.err = err
	r.provider.mu.Unlock()
	r.Manager.mu.Lock()
	r.entries["edge1.example.net"].next = time.Time{}
	r.poke()
	r.Manager.mu.Unlock()
}

// TestWatchFails: what changes meanwhile is found when it works again.
func TestWatchFails(t *testing.T) {
	r := newRig(t)
	r.have("192.0.2.1")
	r.Configure([]Name{edge()})
	r.wait(t, "edge1.example.net A 192.0.2.1", good)
	r.mu.Lock()
	r.addresses = []netif.Lasting{{Addr: netip.MustParseAddr("192.0.2.2")}} // nobody tells
	fail := r.fail
	r.mu.Unlock()
	fail(errors.New("the kernel stopped reporting addresses"))
	r.wait(t, "edge1.example.net A 192.0.2.2", good)
}

func TestOnlyWhatIsWanted(t *testing.T) {
	r := newRig(t)
	r.have("10.0.0.1", "2001:db8::1")
	n := edge()
	n.IPv6, n.Private = false, true
	r.Configure([]Name{n})
	r.wait(t, "edge1.example.net A 10.0.0.1", good)
	n.TTL = 300
	r.Configure([]Name{n})
	r.wait(t, "edge1.example.net A 10.0.0.1", func(s Status) bool {
		r.provider.mu.Lock()
		defer r.provider.mu.Unlock()
		return good(s) && r.records[0].TTL == 300
	})
}

// TestRecordsOfOthers stay until somebody allows it, and a problem with one family does not
// keep the other.
func TestRecordsOfOthers(t *testing.T) {
	r := newRig(t)
	r.records = []dnsprovider.Record{
		{ID: "x", Type: "A", Name: "edge1.example.net", Content: "198.51.100.1", Comment: "axion r2"},
		{ID: "y", Type: "A", Name: "edge1.example.net", Content: "192.0.2.1", Proxied: new(true)},
	}
	r.have("192.0.2.1", "2001:db8::1")
	r.Configure([]Name{edge()})
	r.wait(t, "edge1.example.net A 192.0.2.1, edge1.example.net A 198.51.100.1, edge1.example.net AAAA 2001:db8::1", func(s Status) bool {
		return failed("198.51.100.1 is not from this router")(s) && fmt.Sprint(s.Addresses) == "[2001:db8::1]"
	})
	if err := r.Manager.Update("edge1.example.net", true); err != nil {
		t.Fatal(err)
	}
	r.wait(t, "edge1.example.net A 192.0.2.1, edge1.example.net AAAA 2001:db8::1", good)
	r.provider.mu.Lock()
	for _, x := range r.records {
		if x.Proxied == nil || *x.Proxied {
			t.Errorf("does not lead to the router: %+v", x)
		}
	}
	r.provider.mu.Unlock()
	if err := r.Manager.Update("other.example.net", false); !errors.Is(err, ErrUnknown) {
		t.Error(err)
	}
}

// TestProblemsOfProvider: changes of other addresses do not shorten the pause.
func TestProblemsOfProvider(t *testing.T) {
	r := newRig(t)
	r.err = errors.New("cloudflare: Authentication error")
	r.have("192.0.2.1")
	r.Configure([]Name{edge()})
	r.wait(t, "", failed("Authentication error"))
	next := r.Status()[0].NextAttempt
	r.have("192.0.2.7", "192.0.2.1")
	time.Sleep(50 * time.Millisecond)
	if s := r.Status()[0]; !s.NextAttempt.Equal(next) {
		t.Errorf("tried again: %+v", s)
	}
	r.provider.mu.Lock()
	r.err = nil
	r.provider.mu.Unlock()
	if err := r.Manager.Update("edge1.example.net", false); err != nil {
		t.Fatal(err)
	}
	r.wait(t, "edge1.example.net A 192.0.2.7", good)
}
