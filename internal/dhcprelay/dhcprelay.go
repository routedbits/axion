// Package dhcprelay passes the messages between hosts that want an address and DHCP
// servers on other networks. It remembers nothing: each message says where it belongs.
package dhcprelay

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/supervise"
	"github.com/routedbits/axion/internal/vrf"
)

// Relay serves the hosts at one interface, for one family.
type Relay struct {
	Interface string
	Servers   []netip.Addr // of one family
	// Instance is the one of the servers.
	Instance string
	// Source is where servers answer to.
	Source netip.Addr
	// Network is an address of this router in the network of the hosts.
	Network netip.Addr
}

func (r Relay) v6() bool { return r.Source.Is6() }

// Status is a relay and what it has done.
type Status struct {
	Interface string       `json:"interface"`
	Family    string       `json:"family"`
	Instance  string       `json:"instance,omitempty"` // of the servers
	Servers   []netip.Addr `json:"servers"`
	Requests  uint64       `json:"requests"`
	Replies   uint64       `json:"replies"`
	// Dropped are messages that were not valid or not from a host on the cable.
	Dropped uint64 `json:"dropped"`
}

type relay struct {
	Relay
	requests, replies, dropped atomic.Uint64
	down                       net.PacketConn // towards the hosts
}

// side is where the servers are.
type side struct {
	instance string
	v6       bool
}

// Agent runs the relays.
type Agent struct {
	Log   *slog.Logger
	Parts *supervise.Supervisor

	configuring sync.Mutex
	indexes     map[string]int
	running     []*supervise.Handle

	mu     sync.Mutex
	relays []*relay
	up     map[side]net.PacketConn
}

// Configure sets what to do. Messages on their way may get lost, which hosts repeat.
func (a *Agent) Configure(l []Relay) {
	a.configuring.Lock()
	defer a.configuring.Unlock()
	// A card that is replaced has another index, and the socket of the old one is deaf.
	indexes := map[string]int{}
	for _, r := range l {
		for _, name := range []string{r.Interface, vrf.Device(r.Instance)} {
			if i, err := net.InterfaceByName(name); err == nil {
				indexes[name] = i.Index
			}
		}
	}
	a.mu.Lock()
	var old []Relay
	for _, r := range a.relays {
		old = append(old, r.Relay)
	}
	a.mu.Unlock()
	if len(l)+len(old) == 0 || reflect.DeepEqual(indexes, a.indexes) && reflect.DeepEqual(l, old) {
		return
	}
	for _, h := range a.running {
		h.Stop()
	}
	a.running, a.indexes = nil, indexes
	a.mu.Lock()
	before := a.relays
	a.relays, a.up = nil, map[side]net.PacketConn{}
	sides := map[side]bool{}
	for _, r := range l {
		n := &relay{Relay: r}
		for _, o := range before { // counters go on
			if o.Interface == r.Interface && o.v6() == r.v6() {
				n.requests.Store(o.requests.Load())
				n.replies.Store(o.replies.Load())
				n.dropped.Store(o.dropped.Load())
			}
		}
		a.relays = append(a.relays, n)
		sides[side{r.Instance, r.v6()}] = true
	}
	relays := slices.Clone(a.relays)
	a.mu.Unlock()
	start := func(name, help string, run func(context.Context) error) {
		a.running = append(a.running, a.Parts.Go(context.Background(), supervise.Part{Name: "dhcp-relay:" + name, Help: help, Run: run}))
	}
	for s := range sides {
		start("servers-"+family(s.v6)+"-"+cmp.Or(s.instance, vrf.Default), "Passes answers of DHCP servers to hosts", func(ctx context.Context) error { return a.answers(ctx, s) })
	}
	for _, r := range relays {
		start(r.Interface+"-"+family(r.v6()), "Passes requests of hosts to DHCP servers", func(ctx context.Context) error { return a.requests(ctx, r) })
	}
}

func family(v6 bool) string {
	if v6 {
		return "inet6"
	}
	return "inet"
}

// Status lists the relays.
func (a *Agent) Status() []Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []Status{}
	for _, r := range a.relays {
		out = append(out, Status{r.Interface, family(r.v6()), r.Instance, r.Servers, r.requests.Load(), r.replies.Load(), r.dropped.Load()})
	}
	slices.SortStableFunc(out, func(x, y Status) int {
		return cmp.Or(cmp.Compare(len(x.Interface), len(y.Interface)), strings.Compare(x.Interface, y.Interface))
	})
	return out
}

const (
	server4 = 67
	client4 = 68
	client6 = 546
	server6 = 547
)

// listen opens the port of servers. Without a device, it hears the default instance.
func listen(ctx context.Context, device string, v6 bool) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		// There is a socket for each interface, and one for the servers.
		return errors.Join(c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1) }), err, outbound.Bind(c, device))
	}}
	if v6 {
		return lc.ListenPacket(ctx, "udp6", fmt.Sprintf("[::]:%d", server6))
	}
	return lc.ListenPacket(ctx, "udp4", fmt.Sprintf("0.0.0.0:%d", server4))
}

// serve reads messages until ctx ends.
func serve(ctx context.Context, c net.PacketConn, handle func(b []byte, from netip.AddrPort)) error {
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	buf := make([]byte, 4096)
	for {
		n, from, err := c.(*net.UDPConn).ReadFromUDPAddrPort(buf)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, unix.ENETDOWN) || errors.Is(err, unix.ECONNREFUSED) || errors.Is(err, unix.EHOSTUNREACH) || errors.Is(err, unix.ENETUNREACH) {
			continue // about something that was sent, or for the moment
		}
		if err != nil {
			return err
		}
		handle(buf[:n], netip.AddrPortFrom(from.Addr().Unmap(), from.Port()))
	}
}

// requests passes what hosts at an interface say to the servers.
func (a *Agent) requests(ctx context.Context, r *relay) error {
	c, err := listen(ctx, r.Interface, r.v6())
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if r.v6() {
		i, err := net.InterfaceByName(r.Interface)
		if err != nil {
			return err
		}
		if err := ipv6.NewPacketConn(c).JoinGroup(i, &net.UDPAddr{IP: net.ParseIP("ff02::1:2")}); err != nil {
			return fmt.Errorf("join the group of DHCP servers: %w", err)
		}
	}
	a.mu.Lock()
	r.down = c
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		r.down = nil
	}()
	return serve(ctx, c, func(b []byte, from netip.AddrPort) {
		var out []byte
		var err error
		if r.v6() {
			out, err = request6(b, r.Interface, r.Network, from.Addr())
		} else {
			network := r.Network
			if network == r.Source {
				network = netip.Addr{}
			}
			out, err = request4(b, r.Interface, r.Source, network)
		}
		if err != nil {
			r.dropped.Add(1)
			return
		}
		a.mu.Lock()
		up := a.up[side{r.Instance, r.v6()}]
		a.mu.Unlock()
		if up == nil {
			return // starts at the moment; the host asks again
		}
		r.requests.Add(1)
		for _, s := range r.Servers {
			if err := send(up, out, r.Source, s); err != nil {
				a.Log.Debug("cannot ask a DHCP server", "interface", r.Interface, "server", s, "error", err)
			}
		}
	})
}

// send uses the source that servers answer to.
func send(c net.PacketConn, b []byte, source, server netip.Addr) (err error) {
	if server.Is6() {
		_, err = ipv6.NewPacketConn(c).WriteTo(b, &ipv6.ControlMessage{Src: source.AsSlice()}, net.UDPAddrFromAddrPort(netip.AddrPortFrom(server, server6)))
		return err
	}
	_, err = ipv4.NewPacketConn(c).WriteTo(b, &ipv4.ControlMessage{Src: source.AsSlice()}, net.UDPAddrFromAddrPort(netip.AddrPortFrom(server, server4)))
	return err
}

// answers passes what servers say to the hosts.
func (a *Agent) answers(ctx context.Context, s side) error {
	c, err := listen(ctx, vrf.Device(s.instance), s.v6)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	a.mu.Lock()
	a.up[s] = c
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		delete(a.up, s)
	}()
	return serve(ctx, c, func(b []byte, from netip.AddrPort) {
		var out []byte
		var circuit string
		var gateway, client netip.Addr
		var err error
		if s.v6 {
			out, circuit, client, err = reply6(b)
		} else {
			out, circuit, gateway, err = reply4(b)
		}
		if err != nil {
			return // requests of hosts are heard here as well
		}
		r, down := a.find(s, from.Addr(), circuit, gateway)
		if down == nil {
			return
		}
		to := netip.AddrPortFrom(netip.AddrFrom4([4]byte{255, 255, 255, 255}), client4) // it has no address yet
		if s.v6 {
			to = netip.AddrPortFrom(client.WithZone(r.Interface), client6)
		}
		if _, err := down.WriteTo(out, net.UDPAddrFromAddrPort(to)); err != nil {
			a.Log.Debug("cannot answer a host", "interface", r.Interface, "error", err)
			return
		}
		r.replies.Add(1)
	})
}

// find returns the relay that an answer is for. It has to come from one of its servers.
func (a *Agent) find(s side, server netip.Addr, circuit string, gateway netip.Addr) (*relay, net.PacketConn) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var found *relay
	for _, r := range a.relays {
		if (side{r.Instance, r.v6()}) != s || !slices.Contains(r.Servers, server) || !s.v6 && gateway != r.Source || circuit != "" && circuit != r.Interface {
			continue
		}
		if found != nil {
			return nil, nil // the server did not say which one
		}
		found = r
	}
	if found == nil {
		return nil, nil
	}
	return found, found.down
}
