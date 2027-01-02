package cli

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/dyndns"
)

func showDynamicDNS() *command {
	addresses := func(n dyndns.Status) string {
		var out []string
		for _, a := range n.Addresses {
			out = append(out, a.String())
		}
		return strings.Join(out, " ")
	}
	state := func(s *Shell, n dyndns.Status) string {
		switch {
		case n.Error != "":
			return s.paint(red, "failed")
		case len(n.Addresses) == 0:
			return "waiting"
		}
		return s.paint(green, "up to date")
	}
	return entries(command{name: "dynamic-dns", help: "Names in DNS that follow the addresses of this router; one of them with its last error"}, "/v1/system/dynamic-dns", func(n dyndns.Status) string { return n.Name },
		func(s *Shell, l []dyndns.Status) {
			s.sorted([]field{{name: "Name"}, {name: "State"}, {name: "Interface", rank: 2}, {name: "Updated", rank: 4}, {name: "Addresses", rank: 1, shorten: cutWords}}, each(l, func(n dyndns.Status) []string {
				return []string{n.Name, state(s, n), cmp.Or(n.Interface, none), cmp.Or(utc(n.Updated), none), cmp.Or(addresses(n), none)}
			}))
		}, func(s *Shell, n dyndns.Status) {
			s.facts([][2]string{{"State", state(s, n)}, {"Provider", n.Provider}, {"Interface", n.Interface}, {"Addresses", addresses(n)}, {"Updated", utc(n.Updated)}, {"Next attempt", utc(n.NextAttempt)}, {"Last error", n.Error}})
		})
}

func updateDynamicDNS(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 1 && (len(args) != 2 || args[1] != "adopt") {
		return errors.New("usage: request system dynamic-dns update <name> [adopt]")
	}
	q := url.Values{}
	if len(args) == 2 {
		q.Set("adopt", "true")
	}
	if err := s.Client.Do(ctx, http.MethodPost, "/v1/system/dynamic-dns/"+url.PathEscape(args[0])+"/update", q, nil, nil); err != nil {
		return err
	}
	s.printf("Started.\n")
	return nil
}

func completeDynamicDNS(s *Shell, ctx context.Context, args []string) (out []config.Candidate) {
	if len(args) == 1 {
		return []config.Candidate{{Word: "adopt", Help: "Replace records of this name that somebody else has made"}}
	}
	if len(args) > 1 {
		return nil
	}
	l, _ := client.Get[[]dyndns.Status](ctx, s.Client, "/v1/system/dynamic-dns", nil) // only a convenience
	for _, n := range l {
		out = append(out, config.Candidate{Word: n.Name, Help: n.Interface})
	}
	return out
}
