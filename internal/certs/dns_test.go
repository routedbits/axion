package certs

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/routedbits/axion/internal/dnsprovider"
)

const dnsToken = "0123456789abcdefghij"

// provider is Cloudflare: an API for records, and a name server that has them.
type provider struct {
	*httptest.Server
	dns net.PacketConn

	mu      sync.Mutex
	records map[string]txtRecord // by ID
	created []string
	refuse  bool
}

func newProvider(t *testing.T) *provider {
	t.Helper()
	p := &provider{records: map[string]txtRecord{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /zones", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("name") == "example.org" {
			reply(w, []dnsprovider.Zone{{ID: "z1", NameServers: []string{"ns.example.org"}}})
			return
		}
		reply(w, []dnsprovider.Zone{})
	})
	mux.HandleFunc("POST /zones/z1/dns_records", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Type, Name, Content string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.refuse || in.Type != "TXT" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Authentication error"}],"result":null}`))
			return
		}
		id := fmt.Sprintf("r%d", len(p.created))
		p.records[id] = txtRecord{name: in.Name, value: strings.Trim(in.Content, `"`)}
		p.created = append(p.created, in.Name)
		reply(w, map[string]string{"id": id})
	})
	mux.HandleFunc("DELETE /zones/z1/dns_records/{id}", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.records, r.PathValue("id"))
		reply(w, map[string]string{"id": r.PathValue("id")})
	})
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+dnsToken {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"Invalid request headers"}]}`))
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(p.Close)
	var err error
	if p.dns, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.dns.Close() })
	go p.answer()
	return p
}

func (p *provider) open(a dnsprovider.Access) dnsprovider.Records {
	return dnsprovider.Cloudflare{Base: p.URL, Token: a.Token, HTTP: http.DefaultClient}
}

func reply(w http.ResponseWriter, result any) {
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": result})
}

// answer serves the records as DNS. edge1 has a CNAME to the alias.
func (p *provider) answer() {
	b := make([]byte, 1500)
	for {
		n, from, err := p.dns.ReadFrom(b)
		if err != nil {
			return
		}
		var q dnsmessage.Message
		if q.Unpack(b[:n]) != nil || len(q.Questions) != 1 {
			continue
		}
		out := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, Authoritative: true}, Questions: q.Questions}
		name := q.Questions[0].Name
		if name.String() == "_acme-challenge."+domain+"." {
			alias := dnsmessage.MustNewName("edge1.example.org.")
			out.Answers = append(out.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: alias}})
			name = alias
		}
		p.mu.Lock()
		for _, r := range p.records {
			if r.name+"." == name.String() && q.Questions[0].Type == dnsmessage.TypeTXT {
				out.Answers = append(out.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET}, Body: &dnsmessage.TXTResource{TXT: []string{r.value}}})
			}
		}
		p.mu.Unlock()
		if packed, err := out.Pack(); err == nil {
			_, _ = p.dns.WriteTo(packed, from)
		}
	}
}

// TestCheckOverDNS: no port opens, and no record is left behind.
func TestCheckOverDNS(t *testing.T) {
	p := newProvider(t)
	directory, c := pebble(t, 5002, "-dnsserver", p.dns.LocalAddr().String())
	m := newManager(t.TempDir(), 0, c)
	m.Listen = func(context.Context) (net.Listener, error) {
		t.Error("a port was opened")
		return nil, net.ErrClosed
	}
	m.Records = p.open
	m.DialDNS = func(ctx context.Context, network, server string) (net.Conn, error) {
		if server != "ns.example.org" {
			t.Errorf("asked %s", server)
		}
		return (&net.Dialer{}).DialContext(ctx, network, p.dns.LocalAddr().String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	// The domain is elsewhere, only the alias is at Cloudflare. The wildcard
	// needs a second record of the same name.
	r := Request{Name: "web", Domains: []string{domain, "*." + domain}, Directory: directory, DNS: DNS{Access: dnsprovider.Access{Token: dnsToken}, Alias: "edge1.example.org"}}
	p.refuse = true
	m.Configure([]Request{r})
	s := wait(t, m, "no failure", func(s Status) bool { return s.Error != "" })
	if !strings.Contains(s.Error, "Authentication error") || strings.Contains(s.Error, dnsToken) {
		t.Errorf("error %q", s.Error)
	}
	p.mu.Lock()
	p.refuse = false
	p.mu.Unlock()
	if err := m.Renew("web"); err != nil {
		t.Fatal(err)
	}
	wait(t, m, "no certificate", func(s Status) bool { return s.Valid })
	if m.Get("web", domain) == nil || m.Get("web", "api."+domain) == nil {
		t.Error("the certificate lacks a name")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.records) != 0 || strings.Join(p.created, " ") != "edge1.example.org edge1.example.org" {
		t.Errorf("created %v, left %v", p.created, p.records)
	}
}

func TestDNSProblems(t *testing.T) {
	p := newProvider(t)
	m := newManager(t.TempDir(), 0, http.DefaultClient)
	m.Records = p.open
	publish := func(token, name string) error {
		remove, err := m.publish(context.Background(), dnsprovider.Access{Token: token}, []txtRecord{{name: name, value: "x"}})
		remove()
		return err
	}
	if err := publish(dnsToken, DNS{}.record("edge1.example.com")); err == nil || !strings.Contains(err.Error(), "no zone for _acme-challenge.edge1.example.com") {
		t.Errorf("err = %v", err)
	}
	if err := publish("wrong", "a.example.org"); err == nil || !strings.Contains(err.Error(), "Invalid request headers") {
		t.Errorf("err = %v", err)
	}
	// Name servers that never answer are reported, with a limit.
	m.DialDNS = func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }
	if err := m.visible(context.Background(), txtRecord{name: "a.example.org", zone: dnsprovider.Zone{NameServers: []string{"ns"}}}, time.Now()); err == nil {
		t.Error("not visible, but no error")
	}
}
