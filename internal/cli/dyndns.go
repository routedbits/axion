package cli

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/dyndns"
)

func showDynamicDNS(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]dyndns.Status](ctx, s.Client, "/v1/system/dynamic-dns", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.table(func(row func(...any)) {
			row("Name", "State", optional(1, "Interface"), optional(2, "Updated"), "Addresses")
			for _, n := range l {
				state, updated, addresses := s.paint(green, "up to date"), "-", []string{}
				switch {
				case n.Error != "":
					state = s.paint(red, "failed")
				case len(n.Addresses) == 0:
					state = "waiting"
				}
				if !n.Updated.IsZero() {
					updated = n.Updated.Format(time.DateTime)
				}
				for _, a := range n.Addresses {
					addresses = append(addresses, a.String())
				}
				if len(addresses) == 0 {
					addresses = []string{"-"}
				}
				row(n.Name, state, n.Interface, updated, strings.Join(addresses, " "))
			}
		})
		for _, n := range l {
			if n.Error != "" {
				s.printf("\n")
				s.paragraph(n.Name + ": " + n.Error)
				s.printf("Next attempt at %s.\n", n.NextAttempt.Format(time.DateTime))
			}
		}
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
	s.printf("Started. See: show system dynamic-dns\n")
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
