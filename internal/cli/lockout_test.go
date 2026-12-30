package cli

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/client"
)

func TestShowLockout(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"source":"198.51.100.7","failures":6,"service":"ssh","user":"root","last":"2026-12-30T10:12:44Z","locked_until":"2026-12-30T10:22:44Z"},
			{"source":"2001:db8:7:1::/64","failures":2,"service":"api","last":"2026-12-30T10:09:03Z"}]`))
	}))
	defer srv.Close()
	r := newRig(t)
	r.Client = client.Remote(strings.TrimPrefix(srv.URL, "https://"), fingerprint(srv))
	r.contains(r.run("show system lockout"), "198.51.100.7", "ssh", "root", "2026-12-30 10:22:44", "2001:db8:7:1::/64")
}
