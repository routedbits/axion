// Package dnsprovider changes records of domains that somebody else serves.
package dnsprovider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// CloudflareAPI is where Cloudflare manages domains.
const CloudflareAPI = "https://api.cloudflare.com/client/v4"

const maxAnswer = 1 << 20

// Cloudflare is a client for the domains that a token gives access to.
type Cloudflare struct {
	Base, Token string
	HTTP        *http.Client
}

// Zone is a domain with all names below it that are no zones of their own.
type Zone struct {
	ID          string   `json:"id"`
	NameServers []string `json:"name_servers"`
}

func (c Cloudflare) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	// The API has none, and the token must not follow one to somewhere else.
	client := *c.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	var answer struct {
		Success bool
		Errors  []struct{ Message string }
		Result  json.RawMessage
	}
	err = json.NewDecoder(io.LimitReader(res.Body, maxAnswer)).Decode(&answer)
	if err == nil && answer.Success {
		if out == nil {
			return nil
		}
		return json.Unmarshal(answer.Result, out)
	}
	var why []string
	for _, e := range answer.Errors {
		why = append(why, e.Message)
	}
	if len(why) == 0 {
		why = []string{res.Status}
	}
	return fmt.Errorf("cloudflare: %s", strings.Join(why, ", "))
}

// Zone finds the zone that a name is in: the longest one that the token knows.
func (c Cloudflare) Zone(ctx context.Context, name string) (Zone, error) {
	for n := name; strings.Contains(n, "."); _, n, _ = strings.Cut(n, ".") {
		var l []Zone
		if err := c.do(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(n), nil, &l); err != nil {
			return Zone{}, err
		}
		if len(l) > 0 {
			return l[0], nil
		}
	}
	return Zone{}, fmt.Errorf("cloudflare: the API token gives access to no zone for %s; it needs Zone Read and DNS Edit", name)
}

// Record is an entry of a zone.
type Record struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"` // in seconds
}

// Create adds a record and returns its ID.
func (c Cloudflare) Create(ctx context.Context, z Zone, r Record) (id string, err error) {
	var created struct {
		ID string `json:"id"`
	}
	err = c.do(ctx, http.MethodPost, "/zones/"+url.PathEscape(z.ID)+"/dns_records", r, &created)
	return created.ID, err
}

// Delete removes a record.
func (c Cloudflare) Delete(ctx context.Context, z Zone, id string) error {
	return c.do(ctx, http.MethodDelete, "/zones/"+url.PathEscape(z.ID)+"/dns_records/"+url.PathEscape(id), nil, nil)
}
