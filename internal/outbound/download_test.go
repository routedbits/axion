package outbound

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/testutil"
)

func TestReadFile(t *testing.T) {
	const content = "system { host-name r1; }"
	sum := sha256.Sum256([]byte(content))
	good := hex.EncodeToString(sum[:])
	mux := http.NewServeMux()
	mux.HandleFunc("/file", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, content) })
	mux.HandleFunc("/private", func(w http.ResponseWriter, r *http.Request) {
		if user, password, _ := r.BasicAuth(); user != "router" || password != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, content)
	})
	plain := httptest.NewServer(mux)
	defer plain.Close()
	mux.HandleFunc("/target", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, content+r.Referer()) })
	mux.Handle("/elsewhere", http.RedirectHandler("/target", http.StatusFound))
	mux.Handle("/insecure", http.RedirectHandler(plain.URL+"/file", http.StatusFound))
	secure := httptest.NewTLSServer(mux)
	defer secure.Close()

	if _, err := ReadFile(context.Background(), secure.URL+"/file", "", 1000); !errors.Is(err, ErrInternal) {
		t.Errorf("a service of the router itself was asked: %v", err)
	}
	dial := (&net.Dialer{}).DialContext // all are on this machine
	if _, err := readFile(context.Background(), secure.URL+"/file", "", 1000, dial); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("an unknown certificate was accepted: %v", err)
	}
	SetAuthorities([]Authority{{Name: "test", PEM: testutil.PEM(secure.Certificate())}})
	defer SetAuthorities(nil)
	login := strings.Replace(secure.URL, "https://", "https://router:secret@", 1)
	for name, x := range map[string]struct {
		url, sum string
		limit    int64
		want     string // the error
	}{
		"https":              {secure.URL + "/file", "", 1000, ""},
		"http and checksum":  {plain.URL + "/file", good, 1000, ""},
		"as large as it may": {secure.URL + "/file", good, int64(len(content)), ""},
		"password":           {login + "/private", "", 1000, ""},
		"token and redirect": {secure.URL + "/elsewhere?token=secret", "", 1000, ""},
		"http":               {plain.URL + "/file", "", 1000, ErrPlain.Error()},
		"redirect to http":   {secure.URL + "/insecure", "", 1000, ErrPlain.Error()},
		"wrong checksum":     {secure.URL + "/file", strings.Repeat("00", 32), 1000, "the checksum " + good},
		"too large":          {secure.URL + "/file", "", int64(len(content)) - 1, "larger"},
		"missing":            {login + "/none", "", 1000, "router:xxxxx@"},
		"file":               {"file:///etc/passwd", "", 1000, "not a http"},
	} {
		b, err := readFile(context.Background(), x.url, x.sum, x.limit, dial)
		if x.want == "" && (err != nil || string(b) != content) || x.want != "" && (err == nil || !strings.Contains(err.Error(), x.want) || len(b) > 0) {
			t.Errorf("%s: %q, %v, want %q", name, b, err, x.want)
		}
	}
}
