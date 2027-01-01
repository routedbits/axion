package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"unicode/utf8"

	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/dns"
)

// DNS runs servers for zones and keeps the contents of these.
type DNS interface {
	Status() dns.Status
	Text(z dns.Stored, version int) (string, error)
	History(z dns.Stored) ([]dns.Version, error)
	Put(ctx context.Context, z dns.Stored, user, text string) (v dns.Version, changed bool, err error)
	Rollback(ctx context.Context, z dns.Stored, version int, user string) (v dns.Version, changed bool, err error)
	Edit(ctx context.Context, z dns.Stored, user string, c dns.Change, r dns.Records, v dns.Values) (out dns.Version, changed bool, err error)
	Forget(z dns.Stored) error
}

// ZoneChange is the answer to new contents of a zone.
type ZoneChange struct {
	Changed bool `json:"changed"` // false if the zone had them already
	dns.Version
}

// ZoneRollbackRequest asks for earlier contents of a zone.
type ZoneRollbackRequest struct {
	// Version counts backwards: 1 is the one before the present one.
	Version int `json:"version"`
}

// RecordsRequest asks for a change of all records with one name and type.
type RecordsRequest struct {
	Change dns.Change `json:"change"` // set, add or delete
	dns.Records
	dns.Values
}

// zone reads which one a request is about. Names become parts of files.
func zone(r *http.Request) (z dns.Stored, err error) {
	server, err1 := dns.ServerName(r.PathValue("server"))
	name, err2 := dns.ZoneName(r.PathValue("zone"))
	if err := errors.Join(err1, err2); err != nil {
		return z, badRequest(err)
	}
	return dns.Stored{Server: server, Zone: name}, nil
}

func (s *Server) dnsRoutes(mux *http.ServeMux) {
	const path = "/v1/dns/zones/{server}/{zone}"
	route := func(method, more string, need auth.Class, h func(w http.ResponseWriter, r *http.Request, z dns.Stored) (any, error)) {
		s.route(mux, method+" "+path+more, need, func(w http.ResponseWriter, r *http.Request) (any, error) {
			z, err := zone(r)
			if err != nil {
				return nil, err
			}
			return h(w, r, z)
		})
	}
	changed := func(v dns.Version, changed bool, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		return ZoneChange{changed, v}, nil
	}
	s.route(mux, "GET /v1/dns", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.DNS.Status(), nil })
	route("GET", "", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request, z dns.Stored) (any, error) {
		n := 0
		if v := r.URL.Query().Get("version"); v != "" {
			var err error
			if n, err = strconv.Atoi(v); err != nil {
				return nil, badRequest(fmt.Errorf("version %q is not a number", v))
			}
		}
		t, err := s.DNS.Text(z, n)
		if err != nil {
			return nil, err
		}
		return text{"text/dns; charset=utf-8", t}, nil
	})
	route("PUT", "", auth.SuperUser, func(w http.ResponseWriter, r *http.Request, z dns.Stored) (any, error) {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, dns.MaxZone))
		if err != nil {
			return nil, err
		}
		if !utf8.Valid(b) {
			return nil, badRequest(errors.New("the zone is not text in UTF-8"))
		}
		return changed(s.DNS.Put(r.Context(), z, identity(r).User, string(b)))
	})
	route("DELETE", "", auth.SuperUser, func(_ http.ResponseWriter, _ *http.Request, z dns.Stored) (any, error) { return nil, s.DNS.Forget(z) })
	route("GET", "/history", auth.ReadOnly, func(_ http.ResponseWriter, _ *http.Request, z dns.Stored) (any, error) { return s.DNS.History(z) })
	route("POST", "/rollback", auth.SuperUser, func(w http.ResponseWriter, r *http.Request, z dns.Stored) (any, error) {
		q, err := body[ZoneRollbackRequest](w, r)
		if err != nil {
			return nil, err
		}
		if q.Version < 1 {
			return nil, badRequest(errors.New("version must be 1 or more"))
		}
		return changed(s.DNS.Rollback(r.Context(), z, q.Version, identity(r).User))
	})
	route("POST", "/records", auth.SuperUser, func(w http.ResponseWriter, r *http.Request, z dns.Stored) (any, error) {
		q, err := body[RecordsRequest](w, r)
		if err != nil {
			return nil, err
		}
		return changed(s.DNS.Edit(r.Context(), z, identity(r).User, q.Change, q.Records, q.Values))
	})
}
