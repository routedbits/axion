package certs

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/acme"
)

func TestAnswersAreLimited(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			t.Error("asks for compression")
		}
		w.Header().Set("Content-Encoding", "gzip")
		z := gzip.NewWriter(w)
		_, _ = io.CopyN(z, zeros{}, 64<<20)
		_ = z.Close()
	}))
	defer srv.Close()
	endless := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.CopyN(w, zeros{}, 64<<20) }))
	defer endless.Close()
	for _, url := range []string{srv.URL, endless.URL} {
		resp, err := limited(http.DefaultClient).Get(url)
		if err != nil {
			t.Fatal(err)
		}
		n, _ := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if n > maxACME {
			t.Errorf("read %d bytes", n)
		}
	}
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }

// A server decides about certificates, not about which names are changed in DNS.
func TestOnlyOwnNamesAreChecked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "n")
		if r.URL.Path == "/" {
			_, _ = io.WriteString(w, `{"newNonce":"http://`+r.Host+`/n","newAccount":"http://`+r.Host+`/a","newOrder":"http://`+r.Host+`/o"}`)
			return
		}
		w.Header().Set("Location", "http://"+r.Host+"/account")
		_, _ = io.WriteString(w, `{"status":"pending","identifier":{"type":"dns","value":"other.example"},"challenges":[{"type":"http-01","url":"http://`+r.Host+`/c","token":"t"}]}`)
	}))
	defer srv.Close()
	m := newManager(t.TempDir(), 0, http.DefaultClient)
	key, err := m.accountKey(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := &acme.Client{Key: key, DirectoryURL: srv.URL + "/"}
	if err := m.authorize(t.Context(), c, []string{"*.r1.example"}, DNS{}, []string{srv.URL + "/z"}); err == nil || !strings.Contains(err.Error(), "nobody asked for") {
		t.Errorf("err = %v", err)
	}
}
