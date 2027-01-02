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
	"github.com/routedbits/axion/internal/vrf"
)

// rpkiServer is a cache, and until when the router does without it for want of memory.
type rpkiServer struct {
	bird.Connection
	StoppedUntil time.Time `json:"stopped_until,omitzero"`
}

func (s *Shell) rpkiServers(ctx context.Context) ([]rpkiServer, error) {
	all, err := client.Get[[]bird.Connection](ctx, s.Client, "/v1/routes/connections", nil)
	if err != nil {
		return nil, err
	}
	m, _ := client.Get[memguard.Status](ctx, s.Client, "/v1/system/memory", nil) // it only explains the state
	l := []rpkiServer{}
	for _, x := range all {
		if x.Kind == bird.RPKI {
			l = append(l, rpkiServer{x, m.HeldUntil})
		}
	}
	return l, nil
}

func showRPKI(s *Shell, ctx context.Context) error {
	l, err := s.rpkiServers(ctx)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.sorted([]field{{name: "Name"}, instance, {name: "State"}, lasting, {name: "IPv4 prefixes", right: true, rank: 4}, {name: "IPv6 prefixes", right: true, rank: 4}, {name: "Address"}}, each(l, func(x rpkiServer) []string {
			c, state := cmp.Or(x.RPKI, &bird.Cache{}), s.paint(red, connecting(x.State))
			switch {
			case x.Up:
				state = s.paint(green, "up")
			case !x.StoppedUntil.IsZero():
				state = s.paint(red, "stopped")
			}
			v4, v6 := count(c.IPv4), count(c.IPv6)
			if !x.Up && c.Session == "" && c.IPv4+c.IPv6 == 0 { // it has never sent any
				v4, v6 = none, none
			}
			return []string{x.Name, cmp.Or(c.Instance, vrf.Default), state, cmp.Or(age(x.Since), none), v4, v6, cmp.Or(c.Address, none)}
		}))
	})
}

// connecting says in words what a connection does that is down: "up Cache-Error-Fatal" is
// one of BIRD's, and its first word is about the protocol.
func connecting(state string) string {
	_, state, _ = strings.Cut(strings.ToLower(strings.ReplaceAll(state, "-", " ")), " ")
	if state == "" || state == "down" {
		return "down"
	}
	return "down, " + state
}

func showCache(s *Shell, ctx context.Context, args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("unexpected argument: %s", args[1])
	}
	all, err := s.rpkiServers(ctx)
	if err != nil {
		return err
	}
	l := []rpkiServer{}
	for _, x := range all {
		if len(args) == 0 || x.Name == args[0] {
			l = append(l, x)
		}
	}
	if len(args) > 0 && len(l) == 0 {
		return fmt.Errorf("there is no RPKI server %s", args[0])
	}
	return s.show(l, func() {
		if len(l) == 0 {
			s.printf("None.\n")
		}
		for i, x := range l {
			if i > 0 {
				s.printf("\n")
			}
			s.cache(x)
		}
	})
}

func (s *Shell) cache(x rpkiServer) {
	c, state := cmp.Or(x.RPKI, &bird.Cache{}), s.paint(map[bool]string{true: green, false: red}[x.Up], x.State)
	if x.Since != "" {
		state += " for " + age(x.Since)
	}
	s.printf("%s, %s\n", s.paint(bold, x.Name), state)
	var facts [][2]string
	fact := func(name, text string) { facts = append(facts, [2]string{name, text}) }
	if !x.StoppedUntil.IsZero() {
		fact("Stopped until", utc(x.StoppedUntil)+", for want of memory")
	}
	if c.Address == "" {
		s.facts(facts)
		return
	}
	seconds := func(n int) string { return duration(time.Duration(n) * time.Second) }
	fact("Server", fmt.Sprintf("%s, port %d, instance %s", c.Address, c.Port, cmp.Or(c.Instance, "default")))
	fact("Protocol", "RTR version "+cmp.Or(c.Version, "-")+", not encrypted")
	if c.Session != "" {
		fact("Data", fmt.Sprintf("session %s, serial %s", c.Session, cmp.Or(c.Serial, "-")))
	}
	fact("Prefixes", fmt.Sprintf("%s IPv4, %s IPv6", count(c.IPv4), count(c.IPv6)))
	if c.Updated != nil {
		fact("Last update", seconds(*c.Updated)+" ago")
	}
	for _, t := range []struct {
		name     string
		left     *int
		interval int
	}{{"Next update", c.Refresh, c.RefreshInterval}, {"Next attempt", c.Retry, c.RetryInterval}, {"Data expires", c.Expire, c.ExpireInterval}} {
		if t.left != nil {
			fact(t.name, fmt.Sprintf("in %s, of %s", seconds(*t.left), seconds(t.interval)))
		}
	}
	s.facts(facts)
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
	l, _ := s.rpkiServers(ctx)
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
	return s.show(r, func() {
		s.sorted([]field{{name: "Prefix"}, {name: "Up to", right: true}, {name: "AS", right: true}, {name: "Servers", rank: 1, shorten: cutWords}}, each(r.Prefixes, func(x *bird.Origin) []string {
			return []string{x.Prefix, "/" + strconv.Itoa(x.MaxLength), strconv.FormatUint(uint64(x.AS), 10), strings.Join(x.Servers, " ")}
		}))
		if r.Truncated {
			s.printf("Only %s prefixes are shown.\n", count(uint64(len(r.Prefixes))))
		}
	})
}
