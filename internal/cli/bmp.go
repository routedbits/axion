package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/relay"
	"github.com/routedbits/axion/internal/vrf"
)

func (s *Shell) stations(ctx context.Context) ([]relay.Status, error) {
	return client.Get[[]relay.Status](ctx, s.Client, "/v1/bmp/stations", nil)
}

func (s *Shell) stationState(x relay.Status) string {
	switch x.State {
	case relay.Connected:
		return s.paint(green, x.State)
	case relay.Starting:
		return x.State
	}
	return s.paint(red, x.State)
}

func showBMP(s *Shell, ctx context.Context) error {
	l, err := s.stations(ctx)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.sorted([]field{{name: "Name"}, instance, {name: "State"}, lasting}, each(l, func(x relay.Status) []string {
			return []string{x.Name, cmp.Or(x.Instance, vrf.Default), s.stationState(x), since(x.Since)}
		}))
	})
}

func showStation(s *Shell, ctx context.Context, args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("unexpected argument: %s", args[1])
	}
	all, err := s.stations(ctx)
	if err != nil {
		return err
	}
	l := []relay.Status{}
	for _, x := range all {
		if len(args) == 0 || x.Name == args[0] {
			l = append(l, x)
		}
	}
	if len(args) > 0 && len(l) == 0 {
		return fmt.Errorf("there is no BMP station %s", args[0])
	}
	return s.show(l, func() {
		if len(l) == 0 {
			s.printf("None.\n")
		}
		for i, x := range l {
			if i > 0 {
				s.printf("\n")
			}
			s.station(x)
		}
	})
}

func (s *Shell) station(x relay.Status) {
	s.printf("%s, %s for %s\n", s.paint(bold, x.Name), s.stationState(x), since(x.Since))
	address := x.Host
	if x.Address != "" && x.Address != x.Host {
		address += " (" + x.Address + ")"
	}
	facts := [][2]string{
		{"Station", fmt.Sprintf("%s, port %d, instance %s", address, x.Port, cmp.Or(x.Instance, "default"))},
		{"Local address", x.LocalAddress},
		{"Routes", strings.Join(x.Monitor, ", ")},
	}
	if x.Remote != "" {
		sent := count(x.Sent) + " bytes"
		if x.LastSent != nil {
			sent += ", the last " + ago(*x.LastSent)
		}
		facts = append(facts, [2]string{"Connection", x.Local + " to " + x.Remote}, [2]string{"Sent", sent},
			[2]string{"Waiting", fmt.Sprintf("%s bytes, limit %d MiB", count(x.Queued), x.BufferLimit>>20)})
	} else {
		facts = append(facts, [2]string{"Buffer limit", fmt.Sprintf("%d MiB", x.BufferLimit>>20)})
	}
	facts = append(facts, [2]string{"Connections", count(x.Connections)})
	if x.Failed > 0 {
		facts = append(facts, [2]string{"Failed attempts", count(x.Failed)})
	}
	if x.NextAttempt != nil {
		facts = append(facts, [2]string{"Next attempt", "in " + duration(time.Until(*x.NextAttempt))})
	}
	if x.LastErrorAt != nil {
		facts = append(facts, [2]string{"Last error", x.LastError + ", " + ago(*x.LastErrorAt)})
	}
	s.facts(facts)
}

// since is how long something lasts, if it is known.
func since(t time.Time) string {
	if !known(t) {
		return none
	}
	return duration(time.Since(t))
}

// ago is when something has happened, if it ever has.
func ago(t time.Time) string {
	if !known(t) {
		return none
	}
	return since(t) + " ago"
}

func clearStation(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: clear bmp station <name>")
	}
	return s.Client.Do(ctx, "POST", "/v1/bmp/clear", nil, api.ClearStationRequest{Station: args[0]}, nil)
}

func completeStation(s *Shell, ctx context.Context, args []string) (out []config.Candidate) {
	if len(args) > 0 {
		return nil
	}
	l, _ := s.stations(ctx)
	for _, x := range l {
		out = append(out, config.Candidate{Word: x.Name, Help: x.State})
	}
	return out
}
