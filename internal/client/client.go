// Package client is a Go client for the API.
package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/supervise"
)

// Client calls the API of one router.
type Client struct {
	base  string
	http  *http.Client
	token string
	lock  string
	note  func(Request)
}

// Request is what a client would send, without the address and the login.
type Request struct {
	Method string
	Path   string // with the query
	// Body is nil, an io.Reader that is sent as it is, or a value for JSON.
	Body any
}

// ErrNotSent is returned instead of an answer while requests are only noted.
var ErrNotSent = errors.New("the request was only shown")

// Noted tells whether requests are only noted. Then they come one after the other.
func (c *Client) Noted() bool { return c.note != nil }

// Note returns a client that passes its requests to f. It sends only those that
// change nothing and have an end, as others may depend on their answers.
func (c *Client) Note(f func(Request)) *Client {
	n := *c
	n.note = f
	return &n
}

// Error is an error reported by the router.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return e.Message }

// IsUnauthorized tells whether err means that a login is needed.
func IsUnauthorized(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusUnauthorized
}

// IsLocked tells whether err means that somebody else has locked the configuration.
func IsLocked(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusLocked
}

// Unix returns a client for the local socket.
func Unix(socket string) *Client {
	// not outbound: a socket on this machine
	return &Client{base: "http://axion", http: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}}}
}

// At returns a client for a base URL.
func At(base string) *Client {
	// not outbound: the command line, which asks a router that its user names
	return &Client{base: base, http: &http.Client{}}
}

// Remote returns a client for a router at host:port. Its own certificate must
// have the given SHA-256 fingerprint. Without one, the router needs a
// certificate from an authority that this machine trusts.
func Remote(address, fingerprint string) *Client {
	if fingerprint == "" {
		// not outbound: the command line on the machine of a user
		return &Client{base: "https://" + address, http: &http.Client{Transport: &http.Transport{
			ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13},
		}}}
	}
	want := strings.ToLower(strings.ReplaceAll(fingerprint, ":", ""))
	// not outbound: as above
	return &Client{base: "https://" + address, http: &http.Client{Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		// not outbound: as above
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			// A name that asks for the own certificate, even if there is a
			// public one.
			ServerName: "axion",
			// Routers have self-signed certificates; the fingerprint check
			// below takes the place of the usual verification.
			InsecureSkipVerify: true, //nolint:gosec // see above
			VerifyConnection: func(cs tls.ConnectionState) error {
				if got := fingerprintOf(cs.PeerCertificates[0]); got != want {
					return fmt.Errorf("the router's certificate has fingerprint %s", got)
				}
				return nil
			},
		},
	}}}
}

func fingerprintOf(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// HasToken tells whether there is one, be it valid or not.
func (c *Client) HasToken() bool { return c.token != "" }

// SetToken sets the session or API token to use.
func (c *Client) SetToken(t string) { c.token = t }

// SetLock sets the ID of the lock on the configuration, "" for none.
func (c *Client) SetLock(id string) { c.lock = id }

// Do sends a request. in may be nil, an io.Reader that is sent as it is, or a
// value that is encoded as JSON. out may be nil, a *string for the raw body, or
// an io.Writer that gets the body while it arrives, or a pointer that the JSON
// answer is decoded into.
func (c *Client) Do(ctx context.Context, method, path string, q url.Values, in, out any) error {
	// Parameters without a value are the same as none.
	q = maps.Clone(q)
	maps.DeleteFunc(q, func(_ string, v []string) bool { return strings.Join(v, "") == "" })
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	if c.note != nil {
		c.note(Request{method, path, in})
		if _, endless := out.(io.Writer); endless || method != http.MethodGet {
			return ErrNotSent
		}
	}
	var body io.Reader
	switch in := in.(type) {
	case nil:
	case io.Reader:
		body = in
	default:
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.lock != "" {
		req.Header.Set("Axion-Lock", c.lock)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL means nothing to users
		}
		var untrusted *tls.CertificateVerificationError
		if errors.As(err, &untrusted) && len(untrusted.UnverifiedCertificates) > 0 {
			return fmt.Errorf("%w\nThe router's certificate has fingerprint %s. If that is what \"show system\" says on the router, use it with -fingerprint",
				err, fingerprintOf(untrusted.UnverifiedCertificates[0]))
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		var e api.Error
		if json.NewDecoder(printable(io.LimitReader(resp.Body, 1<<20))).Decode(&e) != nil || e.Message == "" {
			e.Message = resp.Status
		}
		return &Error{resp.StatusCode, e.Message}
	}
	switch out := out.(type) {
	case nil:
		return nil
	case io.Writer:
		_, err := io.Copy(out, resp.Body)
		return err
	case *string:
		b, err := io.ReadAll(resp.Body)
		*out = string(b)
		return err
	default:
		return json.NewDecoder(printable(resp.Body)).Decode(out)
	}
}

// Stream calls f for each value of an answer without known end. Cancelling ctx
// is the normal way to end it and not an error.
func Stream[T any](ctx context.Context, c *Client, method, path string, q url.Values, in any, f func(T) error) error {
	r, w := io.Pipe()
	supervise.Go("client", func() {
		err := errors.New("internal error, see the log") // if this panics
		defer func() { _ = w.CloseWithError(err) }()
		err = c.Do(ctx, method, path, q, in, io.Writer(w))
	})
	defer func() { _ = r.Close() }()
	d := json.NewDecoder(printable(r))
	for {
		var raw json.RawMessage
		err := d.Decode(&raw)
		if ctx.Err() != nil || errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		var failed api.Error
		if json.Unmarshal(raw, &failed) == nil && failed.Message != "" {
			return &Error{Message: failed.Message}
		}
		var v T
		if err := json.Unmarshal(raw, &v); err != nil {
			return err
		}
		if err := f(v); err != nil {
			return err
		}
	}
}

// Get fetches a value.
func Get[T any](ctx context.Context, c *Client, path string, q url.Values) (v T, err error) {
	err = c.Do(ctx, http.MethodGet, path, q, nil, &v)
	return v, err
}

// Post sends a request and returns its result.
func Post[T any](ctx context.Context, c *Client, path string, in any) (v T, err error) {
	err = c.Do(ctx, http.MethodPost, path, nil, in, &v)
	return v, err
}

// Login opens a session and uses it from now on.
func (c *Client) Login(ctx context.Context, user, password string) (api.Session, error) {
	s, err := Post[api.Session](ctx, c, "/v1/login", api.LoginRequest{User: user, Password: password})
	if err == nil {
		c.token = s.Token
	}
	return s, err
}

// Logout ends the session.
func (c *Client) Logout(ctx context.Context) error { return c.logout(ctx, nil) }

// LogoutIdle ends the session because nobody uses it.
func (c *Client) LogoutIdle(ctx context.Context) error {
	return c.logout(ctx, url.Values{"reason": {"idle"}})
}

func (c *Client) logout(ctx context.Context, q url.Values) error {
	err := c.Do(ctx, http.MethodPost, "/v1/logout", q, nil, nil)
	c.token = ""
	return err
}

// Edit changes the candidate.
func (c *Client) Edit(ctx context.Context, ops ...api.Operation) error {
	return c.Do(ctx, http.MethodPatch, "/v1/config/candidate", nil, api.EditRequest{Operations: ops}, nil)
}

// Rename gives a list entry of the candidate another path, and returns the statements that
// refer to it.
func (c *Client) Rename(ctx context.Context, path, to []string) ([]string, error) {
	var out api.EditResult
	err := c.Do(ctx, http.MethodPatch, "/v1/config/candidate", nil, api.EditRequest{Operations: []api.Operation{{Op: "rename", Path: path, To: to}}}, &out)
	return out.References, err
}

// Load replaces the candidate or merges into it.
func (c *Client) Load(ctx context.Context, format, mode string, r io.Reader) error {
	return c.Do(ctx, http.MethodPut, "/v1/config/candidate", url.Values{"format": {format}, "mode": {mode}}, r, nil)
}

// Commit activates the candidate.
func (c *Client) Commit(ctx context.Context, req api.CommitRequest) error {
	return c.Do(ctx, http.MethodPost, "/v1/config/commit", nil, req, nil)
}

// Config returns a configuration as text.
func (c *Client) Config(ctx context.Context, source, format string, path []string) (string, error) {
	return Get[string](ctx, c, "/v1/config", url.Values{"source": {source}, "format": {format}, "path": path})
}

// Diff compares two configurations.
func (c *Client) Diff(ctx context.Context, from, to string) (string, error) {
	return Get[string](ctx, c, "/v1/config/diff", url.Values{"from": {from}, "to": {to}})
}

// Rollback loads an earlier configuration into the candidate.
func (c *Client) Rollback(ctx context.Context, id int) error {
	return c.Do(ctx, http.MethodPost, "/v1/config/rollback", nil, api.RollbackRequest{ID: id}, nil)
}

// Routes queries the routing table.
func (c *Client) Routes(ctx context.Context, r bird.RouteQuery) (api.Routes, error) {
	q := url.Values{"instance": {r.Instance}, "for": {r.For}, "neighbor": {r.Neighbor}, "view": {r.View}, "family": {r.Family}, "after": {r.After},
		"origin-as": {r.OriginAS}, "neighbor-as": {r.NeighborAS}, "through-as": {r.ThroughAS}, "as-path": {r.ASPath}, "as-path-length": {r.PathLength}, "community": {r.Community}, "rpki": {r.RPKI}, "protocol": {r.Protocol}}
	for name, set := range map[string]bool{"active": r.Active, "orlonger": r.OrLonger, "count": r.Count} {
		if set {
			q.Set(name, "true")
		}
	}
	if r.Limit > 0 {
		q.Set("limit", strconv.Itoa(r.Limit))
	}
	return Get[api.Routes](ctx, c, "/v1/routes", q)
}

// Origins queries which AS may announce which prefixes.
func (c *Client) Origins(ctx context.Context, o bird.OriginQuery) (api.Origins, error) {
	q := url.Values{"for": {o.For}, "server": {o.Server}}
	if o.AS != nil {
		q.Set("as", strconv.FormatUint(uint64(*o.AS), 10))
	}
	if o.Limit > 0 {
		q.Set("limit", strconv.Itoa(o.Limit))
	}
	return Get[api.Origins](ctx, c, "/v1/rpki/prefixes", q)
}

// Upgrade uploads a system image.
func (c *Client) Upgrade(ctx context.Context, r io.Reader, o api.UpgradeOptions, out any) error {
	q := url.Values{}
	if o.SHA256 != "" {
		q.Set("sha256", o.SHA256)
	}
	if o.Stage {
		q.Set("stage", "true")
	}
	return c.Do(ctx, http.MethodPut, "/v1/system/software", q, r, out)
}
