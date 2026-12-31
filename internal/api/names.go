package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/supervise"
)

const (
	// maxAddresses limits how many addresses of a name are looked at, half of them for
	// each family if both have more.
	maxAddresses = 8
	// nameTime limits all queries for the routes to one name.
	nameTime = 30 * time.Second
)

// destination tells whether somebody asks for the routes to a name. One without a dot
// is more likely a word that was mistyped, and must not leave the router.
func destination(text string) (name string, ok bool) {
	name = strings.TrimSuffix(text, ".")
	if !strings.Contains(name, ".") {
		return "", false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", false
	}
	name, err := schema.Host.Parse(name)
	return name, err == nil
}

// lookUp finds the addresses if a request for routes has a name, and adds them to it.
func (s *Server) lookUp(r *http.Request, user string) (*http.Request, error) {
	q := r.URL.Query()
	name, ok := destination(q.Get("for"))
	if !ok {
		return r, nil
	}
	if q.Get("orlonger") == "true" || q.Get("after") != "" {
		return r, badRequest(errors.New("orlonger and after need a prefix, not a name"))
	}
	var families []string
	switch f := q.Get("family"); f {
	case "":
		families = []string{bird.Inet, bird.Inet6}
	case bird.Inet, bird.Inet6:
		families = []string{f}
	default:
		return r, badRequest(fmt.Errorf("unknown family %q", f))
	}
	if err := s.lookups.wait(r.Context(), user); err != nil {
		return r, err
	}
	defer s.lookups.give(user)
	l, err := s.addresses(r.Context(), name, families)
	return r.WithContext(context.WithValue(r.Context(), lookupKey, l)), err
}

// addresses looks up a name. An answer for one family is worth something without the
// other.
func (s *Server) addresses(ctx context.Context, name string, families []string) (*Lookup, error) {
	ctx, cancel := context.WithTimeout(ctx, resolveTime)
	defer cancel()
	out := &Lookup{Name: name, Addresses: []netip.Addr{}}
	found, waiting := make([][]netip.Addr, len(families)), make([]<-chan error, len(families))
	for i, f := range families {
		waiting[i] = supervise.Result("lookup", func() (err error) {
			found[i], err = s.addressesOf(ctx, name, f)
			return err
		})
	}
	var problem error
	for i, w := range waiting {
		if err := <-w; err != nil {
			out.Failed = append(out.Failed, families[i])
			problem = err
		}
	}
	all, left := 0, maxAddresses
	for i, l := range found {
		all += len(l)
		share := left
		if i == 0 && len(found) == 2 {
			share = max(left/2, left-len(found[1]))
		}
		l = l[:min(len(l), share)]
		left -= len(l)
		out.Addresses = append(out.Addresses, l...)
	}
	out.More = all - len(out.Addresses)
	switch {
	case all > 0:
		return out, nil
	case problem != nil:
		return nil, failure{http.StatusBadGateway, fmt.Errorf("cannot look up %s: %w", name, problem)}
	case len(families) == 1:
		return nil, badRequest(fmt.Errorf("%s has no address of family %s", name, families[0]))
	}
	return nil, badRequest(fmt.Errorf("%s has no address", name))
}

// addressesOf looks up the addresses of one family. None is not an error.
func (s *Server) addressesOf(ctx context.Context, name, family string) ([]netip.Addr, error) {
	network := map[string]string{bird.Inet: "ip4", bird.Inet6: "ip6"}[family]
	l, err := s.Resolver.LookupNetIP(ctx, network, name+".") // the dot: as it is, without the own domain
	var missing *net.DNSError
	var unsuitable *net.AddrError // IPv4 in disguise
	switch {
	case errors.As(err, &missing) && missing.IsNotFound, errors.As(err, &unsuitable):
		return nil, nil
	case errors.As(err, &missing):
		return nil, errors.New(missing.Err)
	case err != nil:
		return nil, err
	}
	for i := range l {
		l[i] = l[i].Unmap().WithZone("")
	}
	slices.SortFunc(l, netip.Addr.Compare)
	return slices.Compact(l), nil
}

// routesToName finds the routes to the addresses of a name.
func (s *Server) routesToName(ctx context.Context, l *Lookup, query bird.RouteQuery) (Routes, error) {
	ctx, cancel := context.WithTimeout(ctx, nameTime)
	defer cancel()
	out := Routes{Lookup: l, Page: bird.Page{Routes: []*bird.Route{}}}
	count, seen := query.Count, map[string]bool{}
	query.Count = false // several addresses may have the same route
	for _, a := range l.Addresses {
		query.For = a.String()
		page, err := s.routesTo(ctx, query)
		if err != nil {
			return Routes{}, err
		}
		if len(page.Routes) == 0 {
			l.Without = append(l.Without, a)
			continue
		}
		if prefix := page.Routes[0].Prefix; !seen[prefix] { // all of them are to the best match
			seen[prefix] = true
			out.Routes = append(out.Routes, page.Routes...)
			out.Total += page.Total
			out.Truncated = out.Truncated || page.Truncated
		}
	}
	if count {
		out.Routes, out.Truncated = []*bird.Route{}, false
	}
	return out, nil
}
