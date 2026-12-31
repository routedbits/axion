package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/memguard"
)

// rpkiHeld explains why no server is connected, if they are stopped.
func (s *Shell) rpkiHeld(ctx context.Context) string {
	m, err := client.Get[memguard.Status](ctx, s.Client, "/v1/system/memory", nil)
	if err != nil || m.HeldUntil.IsZero() {
		return ""
	}
	return fmt.Sprintf("%s for want of memory, see: show system memory\n", s.paint(red, "Stopped until "+m.HeldUntil.Local().Format(time.DateTime)))
}

func showRPKI(s *Shell, ctx context.Context) error {
	l, err := s.connections(ctx, bird.RPKI)
	if err != nil {
		return err
	}
	held := s.rpkiHeld(ctx)
	return s.show(l, func() {
		if len(l) == 0 {
			s.printf("No RPKI server is configured.\n")
			return
		}
		s.table(func(row func(...any)) {
			row("Name", "State", "For", "Address", "IPv4 prefixes", "IPv6 prefixes")
			for _, x := range l {
				c := cmp.Or(x.RPKI, &bird.Cache{})
				row(x.Name, s.connectionState(x), age(x.Since), cmp.Or(c.Address, "-"), count(c.IPv4), count(c.IPv6))
			}
		})
		s.printf("%s", held)
	})
}

func showCache(s *Shell, ctx context.Context, args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("unexpected argument: %s", args[1])
	}
	all, err := s.connections(ctx, bird.RPKI)
	if err != nil {
		return err
	}
	l := []bird.Connection{}
	for _, x := range all {
		if len(args) == 0 || x.Name == args[0] {
			l = append(l, x)
		}
	}
	if len(args) > 0 && len(l) == 0 {
		return fmt.Errorf("there is no RPKI server %s", args[0])
	}
	held := s.rpkiHeld(ctx)
	return s.show(l, func() {
		if len(l) == 0 {
			s.printf("No RPKI server is configured.\n")
			return
		}
		s.printf("%s", held)
		for i, x := range l {
			if i > 0 {
				s.printf("\n")
			}
			s.cache(x)
		}
	})
}

func (s *Shell) cache(x bird.Connection) {
	c := cmp.Or(x.RPKI, &bird.Cache{})
	s.printf("%s, %s for %s\n", s.paint(bold, x.Name), s.connectionState(x), age(x.Since))
	if c.Address == "" {
		s.printf("  Not tried: it is disabled, stopped, or its name was never found in DNS. \"show log match rpki\" tells more.\n")
		return
	}
	seconds := func(n int) string { return duration(time.Duration(n) * time.Second) }
	s.table(func(row func(...any)) {
		row("  Server:", fmt.Sprintf("%s, port %d, instance %s", c.Address, c.Port, cmp.Or(c.Instance, "default")))
		row("  Protocol:", "RTR version "+cmp.Or(c.Version, "-")+", not encrypted")
		if c.Session != "" {
			row("  Data:", fmt.Sprintf("session %s, serial %s", c.Session, cmp.Or(c.Serial, "-")))
		}
		row("  Prefixes:", fmt.Sprintf("%s IPv4, %s IPv6", count(c.IPv4), count(c.IPv6)))
		if c.Updated != nil {
			row("  Last update:", seconds(*c.Updated)+" ago")
		}
		for _, t := range []struct {
			name     string
			left     *int
			interval int
		}{{"  Next update:", c.Refresh, c.RefreshInterval}, {"  Next attempt:", c.Retry, c.RetryInterval}, {"  Data expires:", c.Expire, c.ExpireInterval}} {
			if t.left != nil {
				row(t.name, fmt.Sprintf("in %s, of %s", seconds(*t.left), seconds(t.interval)))
			}
		}
	})
}

func clearCache(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: clear rpki server <name>")
	}
	if !s.Confirm("Its data is missing until it has been loaded again, so invalid routes may be accepted meanwhile. Continue?") {
		return nil
	}
	return s.Client.Do(ctx, "POST", "/v1/rpki/clear", nil, api.ClearCacheRequest{Server: args[0]}, nil)
}

func completeCache(s *Shell, ctx context.Context, args []string) (out []config.Candidate) {
	if len(args) > 0 {
		return nil
	}
	l, _ := s.connections(ctx, bird.RPKI)
	for _, x := range l {
		out = append(out, config.Candidate{Word: x.Name, Help: x.State})
	}
	return out
}

var (
	originOptions = options{
		{name: "as", value: "<number>", help: "Only what this AS may announce"},
		{name: "server", value: "<name>", help: "Only what one cache says", dynamic: completeCache},
	}
	completeOrigin = hint("<address|prefix>", "Only entries for it and for larger networks around it, which decide whether it is valid")
)

func showOrigins(s *Shell, ctx context.Context, args []string) error {
	o, dest, err := originOptions.parse(args, 1)
	if err != nil {
		return err
	}
	q := bird.OriginQuery{For: strings.Join(dest, ""), Server: o["server"]}
	if v := o["as"]; v != "" {
		n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(v), "AS"), 10, 32)
		if err != nil {
			return fmt.Errorf("%s is not the number of an AS", v)
		}
		as := uint32(n)
		q.AS = &as
	}
	r, err := s.Client.Origins(ctx, q)
	if err != nil {
		return err
	}
	held := s.rpkiHeld(ctx)
	return s.show(r, func() {
		if len(r.Prefixes) == 0 {
			s.printf("None.\n%s", held)
			return
		}
		s.table(func(row func(...any)) {
			row("Prefix", "Up to", "AS", "Servers")
			for _, x := range r.Prefixes {
				row(x.Prefix, "/"+strconv.Itoa(x.MaxLength), x.AS, strings.Join(x.Servers, " "))
			}
		})
		if r.Truncated {
			s.printf("Only the first %d are shown. Give a prefix or an AS to see less.\n", len(r.Prefixes))
		}
	})
}
