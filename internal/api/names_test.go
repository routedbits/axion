package api_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
)

// TestRoutesToName asks for the routes to all addresses of a name.
func TestRoutesToName(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	get := func(query string) string {
		t.Helper()
		w := r.do(r.remote, "read-only", "GET", "/v1/routes?for="+query, "")
		var x api.Routes
		if err := json.Unmarshal(w.Body.Bytes(), &x); err != nil || w.Code != 200 {
			t.Fatalf("%s: %d %s", query, w.Code, w.Body)
		}
		if n := map[bool]int{true: 4, false: x.Total}[strings.HasPrefix(query, "www") && !strings.Contains(query, "inet")]; x.Total != n {
			t.Errorf("%s: %d routes in total, want %d", query, x.Total, n)
		}
		var out []string
		for _, p := range x.Routes {
			out = append(out, p.Prefix)
		}
		if x.Lookup == nil {
			return strings.Join(out, " ")
		}
		b, _ := json.Marshal(x.Lookup)
		return strings.Join(out, " ") + " " + string(b)
	}
	r.want(502, r.do(r.remote, "read-only", "GET", "/v1/routes?for=www.example.com", ""), "cannot look up www.example.com")
	r.Names = map[string][]string{
		"www.example.com.":    {"2001:db8::2", "10.0.0.2", "10.0.0.1", "2001:db8::1", "2001:db9::1"},
		"v4.example.com.":     {"10.0.0.1"},
		"many.example.com.":   {"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8", "10.0.0.9", "10.0.0.10"},
		"both.example.com.":   {"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "2001:db8::1", "2001:db8::2", "2001:db8::3"},
		"half.example.com.":   {"10.0.0.1", "no answer for inet6"},
		"hidden.example.com.": {"::ffff:10.0.0.1"},
	}
	// Paths of the same prefix are there once, whatever number of addresses is in it.
	for query, want := range map[string]string{
		"www.example.com":               `10.0.0.0/8 10.0.0.0/8 2001:db8::/32 {"name":"www.example.com","addresses":["10.0.0.1","10.0.0.2","2001:db8::1","2001:db8::2","2001:db9::1"],"without_route":["2001:db9::1"]}`,
		"WWW.Example.com.&family=inet6": `2001:db8::/32 {"name":"www.example.com","addresses":["2001:db8::1","2001:db8::2","2001:db9::1"],"without_route":["2001:db9::1"]}`,
		"www.example.com&count=true":    ` {"name":"www.example.com","addresses":["10.0.0.1","10.0.0.2","2001:db8::1","2001:db8::2","2001:db9::1"],"without_route":["2001:db9::1"]}`,
		"many.example.com":              `10.0.0.0/8 10.0.0.0/8 {"name":"many.example.com","addresses":["10.0.0.1","10.0.0.2","10.0.0.3","10.0.0.4","10.0.0.5","10.0.0.6","10.0.0.7","10.0.0.8"],"more":2}`,
		"both.example.com":              `10.0.0.0/8 10.0.0.0/8 2001:db8::/32 {"name":"both.example.com","addresses":["10.0.0.1","10.0.0.2","10.0.0.3","10.0.0.4","10.0.0.5","2001:db8::1","2001:db8::2","2001:db8::3"],"more":1}`,
		"half.example.com":              `10.0.0.0/8 10.0.0.0/8 {"name":"half.example.com","addresses":["10.0.0.1"],"failed":["inet6"]}`,
	} {
		if got := get(query); got != want {
			t.Errorf("%s:\n%s\nwant\n%s", query, got, want)
		}
	}
	for query, want := range map[string]string{
		"no.example.com":                   "no.example.com has no address",
		"v4.example.com&family=inet6":      "v4.example.com has no address of family inet6",
		"hidden.example.com&family=inet6":  "hidden.example.com has no address of family inet6",
		"www.example.com&orlonger=true":    "not a name",
		"www.example.com&after=10.0.0.0/8": "not a name",
		"www.example.com&family=x":         "unknown family",
	} {
		r.want(400, r.do(r.remote, "read-only", "GET", "/v1/routes?for="+query, ""), want)
	}
	r.want(502, r.do(r.remote, "read-only", "GET", "/v1/routes?family=inet6&for=half.example.com", ""), "cannot look up half.example.com")
	// None of these is a name to ask for.
	for _, x := range []string{"routs", "10.0.0.0/8", "10.0.0.300", "a%0Ab.example.com", "a_b.example.com"} {
		r.Query.For = ""
		r.do(r.remote, "read-only", "GET", "/v1/routes?for="+x, "")
		if r.Query.For == "" {
			t.Errorf("%s was looked up", x)
		}
	}
}

// TestSlowNameServer: whoever waits for DNS does not keep others from asking for routes.
func TestSlowNameServer(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	asked := make(chan bool, 100)
	r.srv.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		asked <- true
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	ctx, cancel := context.WithCancel(context.Background())
	var all sync.WaitGroup
	for _, name := range []string{"a", "b", "c"} { // the resolver merges lookups of the same name
		all.Go(func() {
			req := httptest.NewRequestWithContext(ctx, "GET", "/v1/routes?for="+name+".example.com", nil)
			req.Header.Set("Authorization", "Bearer read-only")
			r.remote.ServeHTTP(httptest.NewRecorder(), req)
		})
	}
	for range 4 { // two requests, two families: all the places for expensive ones
		<-asked
	}
	begin := time.Now()
	r.want(200, r.do(r.remote, "read-only", "GET", "/v1/routes?for=10.0.0.1", ""), "10.0.0.0/8")
	if d := time.Since(begin); d > time.Second {
		t.Errorf("took %v", d)
	}
	cancel()
	all.Wait()
}
