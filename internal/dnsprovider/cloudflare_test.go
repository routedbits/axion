package dnsprovider

import (
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestRedirect: the token is for the API and for nobody else.
func TestRedirect(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("asked with %q", r.Header.Get("Authorization"))
	}))
	defer other.Close()
	api := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer api.Close()
	c := Cloudflare{Base: api.URL, Token: "0123456789abcdefghij", HTTP: http.DefaultClient}
	if _, err := c.Zone(t.Context(), "a.example.net"); err == nil || !strings.Contains(err.Error(), "307") {
		t.Errorf("err = %v", err)
	}
}

// TestRecords: an update says everything that the router decides, and nothing else.
func TestRecords(t *testing.T) {
	var got []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, r.Method+" "+r.URL.String()+" "+string(b))
		_, _ = io.WriteString(w, `{"success":true,"result":[{"id":"1","type":"A","name":"a.example.net","content":"192.0.2.1","ttl":60,"proxied":true},{"id":"2","type":"A","name":"b.example.net","content":"192.0.2.2","ttl":1}]}`)
	}))
	defer api.Close()
	c := Cloudflare{Base: api.URL, Token: "0123456789abcdefghij", HTTP: http.DefaultClient}
	z := Zone{ID: "z"}
	l, err := c.List(t.Context(), z, "a.example.net")
	yes, no := true, false
	if want := []Record{{ID: "1", Type: "A", Name: "a.example.net", Content: "192.0.2.1", TTL: 60, Proxied: &yes}}; err != nil || !reflect.DeepEqual(l, want) {
		t.Errorf("%+v, %v", l, err)
	}
	if err := c.Update(t.Context(), z, Record{ID: "1", Type: "A", Name: "a.example.net", Content: "192.0.2.3", TTL: 60, Comment: "axion r1"}); err != nil {
		t.Error(err)
	}
	if err := c.Delete(t.Context(), z, "1"); err != nil {
		t.Error(err)
	}
	got = append(got, "")
	_, _ = c.Create(t.Context(), z, Record{Type: "A", Name: "a.example.net", Content: "192.0.2.3", TTL: 60, Proxied: &no})
	_, _ = c.Create(t.Context(), z, Record{Type: "TXT", Name: "a.example.net", Content: "x", TTL: 60})
	want := []string{
		"GET /zones/z/dns_records?per_page=100&name=a.example.net ",
		`PATCH /zones/z/dns_records/1 {"type":"A","name":"a.example.net","content":"192.0.2.3","ttl":60,"comment":"axion r1"}`,
		"DELETE /zones/z/dns_records/1 ",
		"",
		`POST /zones/z/dns_records {"type":"A","name":"a.example.net","content":"192.0.2.3","ttl":60,"proxied":false}`,
		`POST /zones/z/dns_records {"type":"TXT","name":"a.example.net","content":"x","ttl":60}`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
