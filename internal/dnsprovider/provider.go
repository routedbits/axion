// Package dnsprovider changes records of domains that somebody else serves.
package dnsprovider

import (
	"context"
	"net"
	"net/http"
)

// Access is what opens a provider. Either the token is set or the server.
type Access struct {
	Token  string // for the API of Cloudflare
	Server Server
}

// Records changes the records of a provider.
type Records interface {
	// Zone finds the zone that a name is in.
	Zone(ctx context.Context, name string) (Zone, error)
	// List returns the addresses of a name, and possibly records of other types.
	List(ctx context.Context, z Zone, name string) ([]Record, error)
	Create(ctx context.Context, z Zone, r Record) (id string, err error)
	// Update replaces what the record with this ID says.
	Update(ctx context.Context, z Zone, r Record) error
	Delete(ctx context.Context, z Zone, id string) error
}

// Zone is a domain with all names below it that are no zones of their own.
type Zone struct {
	ID          string   `json:"id"`
	NameServers []string `json:"name_servers"`
}

// Record is an entry of a zone.
type Record struct {
	ID      string `json:"id,omitempty"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"` // in seconds
	// Comment says whose record it is.
	Comment string `json:"comment,omitempty"`
	// Proxied records lead to the provider, which passes the traffic on. Without a value, the
	// provider decides or keeps what it has.
	Proxied *bool `json:"proxied,omitempty"`
}

// Net is how to reach providers.
type Net struct {
	HTTP *http.Client
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
}

// Open returns the records that somebody has access to.
func (n Net) Open(a Access) Records {
	if a.Server != (Server{}) {
		return Updates{Server: a.Server, Dial: n.Dial}
	}
	return Cloudflare{Base: CloudflareAPI, Token: a.Token, HTTP: n.HTTP}
}
