package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/vrf"
)

// pluggables are SFP modules and the like, with light or without.
const pluggables = "pluggables"

const offload = "offload"

func completeInterface(s *Shell, ctx context.Context, args []string) []config.Candidate {
	switch {
	case len(args) == 1 && args[0] != "detail":
		return []config.Candidate{{Word: offload, Help: offloadHelp}, {Word: pluggables, Help: "The module in it: type, light levels, temperature"}}
	case len(args) > 0:
		return nil
	}
	out := []config.Candidate{{Word: "detail", Help: "Everything about all interfaces"}}
	l, _ := client.Get[[]api.Interface](ctx, s.Client, "/v1/interfaces", nil)
	for _, i := range l {
		out = append(out, config.Candidate{Word: i.Name, Help: i.Description})
	}
	return out
}

func showInterfaces(s *Shell, ctx context.Context, args []string) error {
	module := len(args) == 2 && args[0] != "detail" && strings.HasPrefix(pluggables, args[1])
	offloading := len(args) == 2 && args[0] != "detail" && strings.HasPrefix(offload, args[1])
	if len(args) > 1 && !module && !offloading {
		return errors.New("usage: show interfaces [<name> [offload|pluggables]|detail]")
	}
	l, err := client.Get[[]api.Interface](ctx, s.Client, "/v1/interfaces", nil)
	if err != nil {
		return err
	}
	all := slices.Clone(l)
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	if name != "" && name != "detail" {
		l = slices.DeleteFunc(l, func(i api.Interface) bool { return i.Name != name })
		if len(l) == 0 {
			return fmt.Errorf("there is no interface %s", name)
		}
	}
	if module {
		return showPluggables(s, ctx, name)
	}
	if offloading {
		return showOffload(s, ctx, name)
	}
	return s.show(l, func() {
		if name == "" {
			s.interfaceTable(l)
			return
		}
		for n, i := range l {
			if n > 0 {
				s.printf("\n")
			}
			s.interfaceDetail(i, slices.DeleteFunc(slices.Clone(all), func(m api.Interface) bool {
				return (m.Member == nil || m.Member.Bundle != i.Name) && (m.Port == nil || m.Port.Bridge != i.Name)
			}))
		}
	})
}

func upDown(b bool) string {
	if b {
		return "up"
	}
	return "down"
}

func addresses(l netif.Link) string {
	var out []string
	for _, a := range l.Addresses {
		out = append(out, a.String())
	}
	return strings.Join(out, " ")
}

// interfaceFields are the columns of the list of interfaces.
var interfaceFields = []field{
	{name: "Interface"}, instance, {name: "State"}, description, lasting,
	{name: "Input", right: true, rank: 5}, {name: "Output", right: true, rank: 5}, {name: "Errors", right: true, rank: 4}, {name: "Drops", right: true, rank: 4},
	{name: "Speed", right: true, rank: 6}, {name: "MTU", right: true, rank: 7},
}

// linkState is a word for what an interface does.
func linkState(l netif.Link) string {
	if !l.Up {
		return "disabled"
	}
	return upDown(l.Carrier)
}

// linkFor is how long the link is up or down. Without it, only the time when it was lost is known.
func linkFor(l netif.Link) string {
	if !l.Up {
		return none
	}
	return since(l.LastChange)
}

// interfaceTable has the errors and drops of both directions in one number.
func (s *Shell) interfaceTable(l []api.Interface) {
	s.list(interfaceFields, each(l, func(i api.Interface) []string {
		in, out, speed := none, none, none
		if r := i.Rates; r != nil {
			in, out = si(r.RxBits, "bps"), si(r.TxBits, "bps")
		}
		if h := i.Hardware; h != nil && h.Speed > 0 {
			speed = speedName(h.Speed)
			if h.Duplex == "half" {
				speed += " half"
			}
		}
		return []string{i.Name, cmp.Or(i.Instance, vrf.Default), linkState(i.Link), cmp.Or(i.Description, none), linkFor(i.Link), in, out,
			count(i.RxErrors + i.TxErrors), count(i.RxDropped + i.TxDropped), speed, strconv.Itoa(i.MTU)}
	}))
}

// showAddresses has a line per address, so that many of them stay readable.
func showAddresses(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]api.Interface](ctx, s.Client, "/v1/interfaces", nil)
	if err != nil {
		return err
	}
	type address struct {
		Interface   string `json:"interface"`
		Address     string `json:"address"`
		Dynamic     bool   `json:"dynamic"`
		Instance    string `json:"instance,omitempty"`
		Description string `json:"description,omitempty"`
	}
	all := []address{}
	for _, i := range l {
		for _, a := range i.Addresses {
			all = append(all, address{i.Name, a.String(), slices.Contains(i.Dynamic, a), i.Instance, i.Description})
		}
	}
	return s.show(all, func() {
		s.list([]field{{name: "Interface"}, {name: "Address"}, instance, {name: "Origin", rank: 4}, description}, each(all, func(a address) []string {
			origin := "static"
			if a.Dynamic {
				origin = "dynamic"
			}
			if p := netip.MustParsePrefix(a.Address).Addr(); p.IsLinkLocalUnicast() && p.Is6() {
				origin = "link-local"
			}
			return []string{a.Interface, a.Address, cmp.Or(a.Instance, vrf.Default), origin, cmp.Or(a.Description, none)}
		}))
	})
}

func (s *Shell) interfaceDetail(i api.Interface, members []api.Interface) {
	state := "disabled"
	if i.Up {
		state = "enabled"
	}
	changes := fmt.Sprintf("%d changes", i.CarrierChanges)
	if known(i.LastChange) {
		changes = fmt.Sprintf("last change %s, %s", ago(i.LastChange), changes)
	}
	s.printf("%s: %s, link is %s (%s)\n", i.Name, state, upDown(i.Carrier), changes)
	var facts [][2]string
	row := func(name, text string) { facts = append(facts, [2]string{name, text}) }
	if i.Description != "" {
		row("  Description:", i.Description)
	}
	if i.Instance != "" {
		row("  Instance:", i.Instance)
	}
	row("  Type:", fmt.Sprintf("%s, MTU %d", i.Kind, i.MTU))
	if b := i.Bundled; b != nil {
		how := "without LACP"
		if b.LACP {
			how = "LACP, " + map[bool]string{true: "fast", false: "slow"}[b.Fast]
			if b.Passive {
				how += ", passive"
			}
		}
		row("  Bundle:", fmt.Sprintf("%s, at least %d working", how, max(b.Minimum, 1)))
		if b.LACP {
			row("  Partner:", cmp.Or(b.Partner, "none"))
		}
		for _, m := range members {
			row("    "+m.Name+":", memberState(m, b.LACP))
		}
	}
	if m := i.Member; m != nil {
		row("  Member of:", m.Bundle)
	}
	if i.Kind == netif.Bridge {
		for _, m := range members {
			row("    "+m.Name+":", portState(m))
		}
	}
	if p := i.Port; p != nil {
		row("  Member of:", p.Bridge)
	}
	if v := i.VLAN; v != nil {
		tag := fmt.Sprintf("%d on %s, %s", v.ID, v.Parent, v.Protocol)
		if o := v.Outer; o != nil {
			tag = fmt.Sprintf("outer %d (%s), inner %d (%s) on %s", o.ID, o.Protocol, v.ID, v.Protocol, v.Parent)
		}
		row("  VLAN:", tag)
	}
	if t := i.Tunnel; t != nil {
		local := "any address"
		if t.Local.IsValid() {
			local = t.Local.String()
		}
		row("  Tunnel:", fmt.Sprintf("%s to %s", local, t.Remote))
		if t.Key != 0 {
			row("  Key:", fmt.Sprint(t.Key))
		}
		if t.Instance != "" {
			row("  Carried in:", "routing instance "+t.Instance)
		}
	}
	if t := i.L2TP; t != nil {
		end := func(a netip.Addr, port uint16) string {
			if port == 0 {
				return a.String()
			}
			return fmt.Sprintf("%s port %d", a, port)
		}
		row("  Tunnel:", fmt.Sprintf("%s to %s over %s", end(t.Local, t.LocalPort), end(t.Remote, t.RemotePort), strings.ToUpper(t.Encapsulation)))
		row("  Tunnel ID:", fmt.Sprintf("%d, remote %d", t.ID, t.RemoteID))
		row("  Session ID:", fmt.Sprintf("%d, remote %d", t.SessionID, t.RemoteSessionID))
		if t.Instance != "" {
			row("  Carried in:", "routing instance "+t.Instance)
		}
	}
	if t := i.VXLAN; t != nil {
		row("  VNI:", fmt.Sprint(t.VNI))
		row("  Tunnel:", fmt.Sprintf("%s port %d", t.Local, t.Port))
		for _, r := range i.Remotes {
			row("  Remote:", r.String())
		}
		if t.Instance != "" {
			row("  Carried in:", "routing instance "+t.Instance)
		}
	}
	mac := i.MAC
	if h := i.Hardware; h != nil {
		if h.PermanentMAC != "" && h.PermanentMAC != mac {
			mac += " (card: " + h.PermanentMAC + ")"
		}
		mode := "unknown to the card"
		if h.Speed > 0 {
			how := "fixed"
			if h.Autoneg {
				how = "negotiated"
			}
			mode = fmt.Sprintf("%s, %s duplex, %s", speedName(h.Speed), h.Duplex, how)
		}
		row("  Speed:", mode)
		row("  Slot:", h.Slot+", driver "+h.Driver)
	}
	if mac != "" {
		row("  MAC address:", mac)
	}
	if q := i.Shaping; q != nil {
		row("  Shaping:", fmt.Sprintf("%s, %d bytes queued, %d packets dropped", si(float64(q.Rate), "bps"), q.Queued, q.Dropped))
	}
	if len(i.Addresses) > 0 {
		row("  Addresses:", addresses(i.Link))
	}
	s.pairs(facts)
	if q := i.Shaping; q != nil && len(q.Classes) > 0 {
		fields := []field{{name: "  Class"}, {name: "Rate", usual: none}, {name: "Packets", right: true}, {name: "Bytes", right: true}, {name: "Dropped", right: true}, {name: "Queued", right: true, rank: 4}, {name: "Delay", right: true, usual: none}}
		rows := each(q.Classes, func(c netif.ShapingClass) []string {
			rate, delay := none, none
			if c.Maximum > 0 {
				rate = bandwidth(c.Guaranteed) + "-" + bandwidth(c.Maximum)
			} else {
				delay = c.Delay.Round(time.Microsecond).String()
			}
			return []string{"  " + c.Name, rate, count(c.Packets), amount(c.Bytes), count(c.Dropped), amount(c.Queued), delay}
		})
		slices.Reverse(rows)
		s.list(fields, rows)
	}
	both := func(title string, rows ...[]string) {
		s.list([]field{{name: "  " + title}, {name: "Input", right: true}, {name: "Output", right: true}}, rows)
	}
	if r := i.Rates; r != nil {
		both(fmt.Sprintf("Rate (%.0f s)", r.Seconds), []string{"    Bits", si(r.RxBits, "bps"), si(r.TxBits, "bps")}, []string{"    Packets", si(r.RxPackets, "pps"), si(r.TxPackets, "pps")})
	}
	both("Total", []string{"    Bytes", count(i.RxBytes), count(i.TxBytes)}, []string{"    Packets", count(i.RxPackets), count(i.TxPackets)},
		[]string{"    Errors", count(i.RxErrors), count(i.TxErrors)}, []string{"    Drops", count(i.RxDropped), count(i.TxDropped)})
	s.paragraph(fmt.Sprintf("  Input errors: crc %s, frame %s, length %s, overrun %s; multicast %s", count(i.RxCRC), count(i.RxFrame), count(i.RxLength), count(i.RxOverrun), count(i.Multicast)))
	s.paragraph(fmt.Sprintf("  Output errors: carrier %s, aborted %s, overrun %s; collisions %s", count(i.TxCarrier), count(i.TxAborted), count(i.TxOverrun), count(i.Collisions)))
}

// bandwidth writes bits per second as in the configuration.
func bandwidth(n uint64) string {
	for _, u := range []struct {
		size float64
		name string
	}{{1e9, "g"}, {1e6, "m"}, {1e3, "k"}} {
		if v := float64(n) / u.size; v >= 1 {
			return fmt.Sprintf("%.4g%s", v, u.name)
		}
	}
	return fmt.Sprint(n)
}

// portState says whether a member of a bridge passes packets.
func portState(l api.Interface) string {
	state := "blocked"
	switch {
	case !l.Up:
		state = "disabled"
	case !l.Carrier:
		state = "no link"
	case l.Port.Forwarding:
		state = "forwarding"
	}
	if l.Port.Isolated {
		state += ", isolated from other tunnels"
	}
	return state
}

// memberState says what a card does in its bundle.
func memberState(l api.Interface, lacp bool) string {
	state := "standby"
	switch {
	case !l.Up:
		state = "disabled"
	case !l.Carrier:
		state = "no link"
	case l.Member.Active:
		state = "active"
	}
	if lacp && l.Carrier && !l.Member.Answered {
		state += ", no LACP from the other side"
	}
	return fmt.Sprintf("%s, %d failures", state, l.Member.Failures)
}

// speedName writes a speed like the configuration does.
func speedName(mbps int) string {
	if mbps < 1000 {
		return fmt.Sprintf("%dm", mbps)
	}
	return fmt.Sprintf("%gg", float64(mbps)/1000)
}

// si writes a rate with a decimal prefix.
func si(v float64, unit string) string {
	for _, prefix := range []string{"", "k", "M", "G"} {
		if v < 1000 {
			if prefix == "" {
				return fmt.Sprintf("%.0f %s", v, unit)
			}
			return fmt.Sprintf("%.2f %s%s", v, prefix, unit)
		}
		v /= 1000
	}
	return fmt.Sprintf("%.2f T%s", v, unit)
}
