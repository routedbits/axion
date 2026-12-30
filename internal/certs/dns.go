package certs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// CloudflareAPI is where Cloudflare manages domains.
const CloudflareAPI = "https://api.cloudflare.com/client/v4"

const (
	// How long to wait until the name servers have a new record. If they cannot
	// be asked, the authority may still see it.
	spreadTime  = time.Minute
	cleanupTime = 30 * time.Second
	recordTTL   = 60 // seconds, the shortest
	maxAnswer   = 1 << 20
)

// DNS says how to prove that domains belong to the user with records instead
// of a connection to the router.
type DNS struct {
	Token string // of the API of Cloudflare, empty to check over HTTP
	// Alias, if set, is where _acme-challenge of all domains leads with a CNAME.
	Alias string
}

// record returns the name of the record for a domain.
func (d DNS) record(domain string) string {
	if d.Alias != "" {
		return d.Alias
	}
	return "_acme-challenge." + domain
}

type cloudflare struct {
	base, token string
	http        *http.Client
}

type zone struct {
	ID          string   `json:"id"`
	NameServers []string `json:"name_servers"`
}

func (c cloudflare) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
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
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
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

// zone finds the zone that a name is in: the longest one that the token knows.
func (c cloudflare) zone(ctx context.Context, name string) (zone, error) {
	for n := name; strings.Contains(n, "."); _, n, _ = strings.Cut(n, ".") {
		var l []zone
		if err := c.do(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(n), nil, &l); err != nil {
			return zone{}, err
		}
		if len(l) > 0 {
			return l[0], nil
		}
	}
	return zone{}, fmt.Errorf("cloudflare: the API token gives access to no zone for %s; it needs Zone Read and DNS Edit", name)
}

type txtRecord struct {
	name, value string
	zone        zone
	id          string
}

// publish creates records and waits until they can be seen. The returned
// function removes them; it must be called after errors too.
func (m *Manager) publish(ctx context.Context, token string, records []txtRecord) (remove func(), err error) {
	c := cloudflare{m.Cloudflare, token, m.HTTP}
	remove = func() {
		// Also if there was no time left.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTime)
		defer cancel()
		for _, r := range records {
			if r.id == "" {
				continue
			}
			if err := c.do(ctx, http.MethodDelete, "/zones/"+url.PathEscape(r.zone.ID)+"/dns_records/"+url.PathEscape(r.id), nil, nil); err != nil {
				m.Log.Warn("cannot remove a DNS record", "name", r.name, "error", err)
			}
		}
	}
	for i := range records {
		r := &records[i]
		if r.zone, err = c.zone(ctx, r.name); err != nil {
			return remove, err
		}
		var created struct {
			ID string `json:"id"`
		}
		if err := c.do(ctx, http.MethodPost, "/zones/"+url.PathEscape(r.zone.ID)+"/dns_records",
			map[string]any{"type": "TXT", "name": r.name, "content": `"` + r.value + `"`, "ttl": recordTTL}, &created); err != nil {
			return remove, fmt.Errorf("create %s: %w", r.name, err)
		}
		r.id = created.ID
	}
	end := time.Now().Add(spreadTime)
	for _, r := range records {
		if err := m.visible(ctx, r, end); err != nil {
			if ctx.Err() != nil {
				return remove, err
			}
			m.Log.Warn("cannot see the new DNS record, trying anyway", "name", r.name, "error", err)
		}
	}
	return remove, nil
}

// visible waits until all name servers of the zone have a record. Others would
// remember that there was none.
func (m *Manager) visible(ctx context.Context, r txtRecord, end time.Time) error {
	for _, server := range r.zone.NameServers {
		resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) { return m.DialDNS(ctx, network, server) }}
		for {
			short, cancel := context.WithTimeout(ctx, 5*time.Second)
			l, err := resolver.LookupTXT(short, r.name+".")
			cancel()
			if err == nil && slices.Contains(l, r.value) {
				break
			}
			if time.Now().After(end) {
				return errors.Join(fmt.Errorf("%s does not have it", server), err)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
	}
	return nil
}
