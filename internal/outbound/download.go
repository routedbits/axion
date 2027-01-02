package outbound

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
)

const maxRedirects = 5

// ErrPlain is returned for downloads that somebody on the way could change.
var ErrPlain = errors.New("without https, the sha256 checksum of the file is needed")

// Checksum decodes a SHA-256 checksum. It may be empty.
func Checksum(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 0 && len(b) != sha256.Size {
		return nil, fmt.Errorf("%q is not a SHA-256 checksum", s)
	}
	return b, nil
}

// Download begins to read what a user of the router has named, with http only if the
// caller verifies its checksum. dial is Elsewhere if it is nil.
func Download(ctx context.Context, address string, verified bool, dial func(ctx context.Context, network, address string) (net.Conn, error)) (*http.Response, error) {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return nil, errors.New("this is not a http or https URL")
	}
	if u.Scheme == "http" && !verified {
		return nil, ErrPlain
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	// Redirects are checked as well, as they open connections, too.
	if dial == nil {
		dial = Elsewhere().DialContext
	}
	trustMu.Lock()
	secure, err := TLS{}.config()
	trustMu.Unlock()
	if err != nil {
		return nil, err
	}
	t := newTransport(dial, secure)
	t.DisableKeepAlives = true
	c := http.Client{Transport: t, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		r.Header.Del("Referer") // there may be a token in it
		if !verified && r.URL.Scheme != "https" {
			return ErrPlain
		}
		if len(via) > maxRedirects {
			return errors.New("too many redirects")
		}
		return nil
	}}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s: %s", u.Redacted(), resp.Status)
	}
	return resp, nil
}

// ReadFile downloads a small file. sum is its SHA-256 checksum, or empty.
func ReadFile(ctx context.Context, address, sum string, limit int64) ([]byte, error) {
	return readFile(ctx, address, sum, limit, nil)
}

func readFile(ctx context.Context, address, sum string, limit int64, dial func(ctx context.Context, network, address string) (net.Conn, error)) ([]byte, error) {
	want, err := Checksum(sum)
	if err != nil {
		return nil, err
	}
	resp, err := Download(ctx, address, len(want) > 0, dial)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	switch got := sha256.Sum256(b); {
	case err != nil:
		return nil, err
	case int64(len(b)) > limit:
		return nil, fmt.Errorf("the file is larger than %d MB", limit>>20)
	case len(want) > 0 && string(got[:]) != string(want):
		return nil, fmt.Errorf("the file has the checksum %s", hex.EncodeToString(got[:]))
	}
	return b, nil
}
