package backup

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// The password and the configuration go to the server that is configured.
func TestRedirects(t *testing.T) {
	var asked atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Add(1) }))
	defer other.Close()
	target := ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/new") {
			_, _ = w.Write([]byte("here"))
			return
		}
		http.Redirect(w, r, target, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c := srv.Client()
	c.CheckRedirect = sameServer
	s := &httpSession{ctx: t.Context(), d: &Destination{Password: "secret"}, base: srv.URL, client: *c}
	target = other.URL
	if _, err := s.do("GET", "/info/refs", receive, nil); err == nil || !strings.Contains(err.Error(), "redirects to http://") || asked.Load() != 0 {
		t.Errorf("%v, asked %d times", err, asked.Load())
	}
	target = srv.URL + "/new"
	body, err := s.do("GET", "/info/refs", receive, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = body.Close()
}
