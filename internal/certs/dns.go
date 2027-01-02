package certs

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/routedbits/axion/internal/dnsprovider"
)

const (
	// How long to wait until the name servers have a new record. If they cannot
	// be asked, the authority may still see it.
	spreadTime  = time.Minute
	cleanupTime = 30 * time.Second
	recordTTL   = 60 // seconds, the shortest
)

// DNS says how to prove that domains belong to the user with records instead
// of a connection to the router.
type DNS struct {
	Access dnsprovider.Access // empty to check over HTTP
	// Alias, if set, is where _acme-challenge of all domains leads with a CNAME.
	Alias string
}

func (d DNS) used() bool { return d.Access != (dnsprovider.Access{}) }

// record returns the name of the record for a domain.
func (d DNS) record(domain string) string {
	if d.Alias != "" {
		return d.Alias
	}
	return "_acme-challenge." + domain
}

type txtRecord struct {
	name, value string
	zone        dnsprovider.Zone
	id          string
}

// publish creates records and waits until they can be seen. The returned
// function removes them; it must be called after errors too.
func (m *Manager) publish(ctx context.Context, access dnsprovider.Access, records []txtRecord) (remove func(), err error) {
	c := m.Records(access)
	remove = func() {
		// Also if there was no time left.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTime)
		defer cancel()
		for _, r := range records {
			if r.id == "" {
				continue
			}
			if err := c.Delete(ctx, r.zone, r.id); err != nil {
				m.Log.Warn("cannot remove a DNS record", "name", r.name, "error", err)
			}
		}
	}
	for i := range records {
		r := &records[i]
		if r.zone, err = c.Zone(ctx, r.name); err != nil {
			return remove, err
		}
		if r.id, err = c.Create(ctx, r.zone, dnsprovider.Record{Type: "TXT", Name: r.name, Content: `"` + r.value + `"`, TTL: recordTTL}); err != nil {
			return remove, fmt.Errorf("create %s: %w", r.name, err)
		}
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
