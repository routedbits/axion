package dnsprovider

import (
	"net/http"
	"net/http/httptest"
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
