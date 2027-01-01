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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/vishvananda/netlink"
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
	// Inside is the instance of the hosts.
	Inside  string
	Servers []netip.Addr // of one family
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
	// Dropped are messages that were not valid, or from somebody else than a host on the
	// cable or one of the servers.
	Dropped uint64 `json:"dropped"`
	// Failed are requests that could not be sent to any server.
	Failed uint64 `json:"failed"`
}

type relay struct {
	Relay
	requests, replies, dropped, failed atomic.Uint64
	down                               net.PacketConn // towards the hosts
	problem                            string         // why requests fail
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
	known  map[string]int // the same indexes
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
	a.relays, a.known, a.up = nil, indexes, map[side]net.PacketConn{}
	sides := map[side]bool{}
	for _, r := range l {
		n := &relay{Relay: r}
		for _, o := range before { // counters go on
			if o.Interface == r.Interface && o.v6() == r.v6() {
				n.requests.Store(o.requests.Load())
				n.replies.Store(o.replies.Load())
				n.dropped.Store(o.dropped.Load())
				n.failed.Store(o.failed.Load())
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
		out = append(out, Status{r.Interface, family(r.v6()), r.Instance, r.Servers, r.requests.Load(), r.replies.Load(), r.dropped.Load(), r.failed.Load()})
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

// message is what arrived, and how.
type message struct {
	b        []byte
	from, to netip.Addr
	index    int // of the interface
}

// serve reads messages until ctx ends.
func serve(ctx context.Context, c net.PacketConn, v6 bool, handle func(message)) error {
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	p4, p6 := ipv4.NewPacketConn(c), ipv6.NewPacketConn(c)
	var err error
	if v6 {
		err = p6.SetControlMessage(ipv6.FlagDst|ipv6.FlagInterface, true)
	} else {
		err = p4.SetControlMessage(ipv4.FlagDst|ipv4.FlagInterface, true)
	}
	if err != nil {
		return err
	}
	buf := make([]byte, 4096)
	for {
		var n int
		var from net.Addr
		var to net.IP
		m := message{}
		if v6 {
			var cm *ipv6.ControlMessage
			if n, cm, from, err = p6.ReadFrom(buf); cm != nil {
				to, m.index = cm.Dst, cm.IfIndex
			}
		} else {
			var cm *ipv4.ControlMessage
			if n, cm, from, err = p4.ReadFrom(buf); cm != nil {
				to, m.index = cm.Dst, cm.IfIndex
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, unix.ENETDOWN) || errors.Is(err, unix.ECONNREFUSED) || errors.Is(err, unix.EHOSTUNREACH) || errors.Is(err, unix.ENETUNREACH) {
			continue // about something that was sent, or for the moment
		}
		if err != nil {
			return err
		}
		m.b, m.from = buf[:n], from.(*net.UDPAddr).AddrPort().Addr().Unmap()
		m.to, _ = netip.AddrFromSlice(to)
		m.to = m.to.Unmap()
		handle(m)
	}
}

// Where hosts ask. Nothing else is taken for a request.
var (
	broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})
	group     = netip.MustParseAddr("ff02::1:2")
)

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
		if err := ipv6.NewPacketConn(c).JoinGroup(i, &net.UDPAddr{IP: group.AsSlice()}); err != nil {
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
	return serve(ctx, c, r.v6(), func(m message) {
		if isReply(m.b, r.v6()) {
			// Servers may be on this side as well, and the kernel prefers this socket.
			a.answer(side{r.Inside, r.v6()}, m)
			return
		}
		var out []byte
		var err error
		switch {
		case m.to != broadcast && m.to != group:
			err = errForeign
		case r.v6():
			out, err = request6(m.b, r.Interface, r.Network, m.from)
		default:
			network := r.Network
			if network == r.Source {
				network = netip.Addr{}
			}
			out, err = request4(m.b, r.Interface, r.Source, network)
		}
		if err != nil {
			r.dropped.Add(1)
			return
		}
		a.ask(r, out)
	})
}

// ask sends a request to all servers.
func (a *Agent) ask(r *relay, b []byte) {
	a.mu.Lock()
	up := a.up[side{r.Instance, r.v6()}]
	a.mu.Unlock()
	if up == nil {
		r.failed.Add(1) // it starts at the moment; the host asks again
		return
	}
	sent, problem := false, ""
	for _, s := range r.Servers {
		if err := send(up, b, r.Source, s); err != nil {
			problem = fmt.Sprintf("server %s from %s: %v", s, r.Source, err)
		} else {
			sent = true
		}
	}
	if sent {
		r.requests.Add(1)
	} else {
		r.failed.Add(1)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if problem != "" && r.problem == "" { // once until it works again
		a.Log.Warn("cannot ask a DHCP server", "interface", r.Interface, "error", problem)
	}
	r.problem = problem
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
	return serve(ctx, c, s.v6, func(m message) {
		if isReply(m.b, s.v6) { // requests of hosts are heard here as well
			a.answer(s, m)
		}
	})
}

// answer passes what a server says to the host.
func (a *Agent) answer(s side, m message) {
	var out []byte
	var circuit string
	var network, client netip.Addr // the network is an address of this router in it
	var err error
	if s.v6 {
		out, circuit, network, client, err = reply6(m.b)
	} else {
		out, circuit, network, err = reply4(m.b)
	}
	if err != nil {
		return
	}
	a.mu.Lock()
	r := a.find(s, m.to, network, circuit)
	var down net.PacketConn
	hosts, index := false, 0
	if r != nil {
		down, index = r.down, a.known[r.Interface]
		for _, x := range a.relays { // whether it came from where hosts are
			hosts = hosts || a.known[x.Interface] == m.index
		}
	}
	a.mu.Unlock()
	if r == nil {
		return
	}
	// A host could send what looks like the answer of a server, for hosts elsewhere.
	if !slices.Contains(r.Servers, m.from) || hosts && !leadsTo(m.from, s.instance, m.index) {
		r.dropped.Add(1)
		return
	}
	if down == nil {
		return
	}
	to := netip.AddrPortFrom(broadcast, client4) // it has no address yet
	if s.v6 {
		// Go remembers the numbers of names, also if a card was replaced.
		to = netip.AddrPortFrom(client.WithZone(strconv.Itoa(index)), client6)
	}
	if _, err := down.WriteTo(out, net.UDPAddrFromAddrPort(to)); err == nil {
		r.replies.Add(1)
	}
}

// find returns the relay that an answer is for.
func (a *Agent) find(s side, to, network netip.Addr, circuit string) *relay {
	var found *relay
	for _, r := range a.relays {
		told := r.Source // for IPv4, servers repeat where they answer to
		if s.v6 {
			told = r.Network
		}
		if (side{r.Instance, r.v6()}) != s || to != r.Source || network != told || circuit != "" && circuit != r.Interface {
			continue
		}
		if found != nil {
			return nil // the server did not say which one
		}
		found = r
	}
	return found
}

// leadsTo tells whether an interface is on the way to a server.
func leadsTo(server netip.Addr, instance string, index int) bool {
	l, err := netlink.RouteGetWithOptions(server.AsSlice(), &netlink.RouteGetOptions{VrfName: vrf.Device(instance), FIBMatch: true})
	if err != nil {
		return false
	}
	return slices.ContainsFunc(l, func(r netlink.Route) bool {
		return r.LinkIndex == index || slices.ContainsFunc(r.MultiPath, func(n *netlink.NexthopInfo) bool { return n.LinkIndex == index })
	})
}
