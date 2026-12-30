// Package outbound opens the connections of the router itself, such as those
// for DNS, downloads and telemetry. All of them can use a routing instance of
// their own for management.
package outbound

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// device is what sockets are bound to. It is global, like the resolver and
// the HTTP transport of the standard library that it applies to.
var device atomic.Pointer[string]

// SetDevice selects a device for new connections; "" for none.
func SetDevice(name string) {
	if Device() == name {
		return
	}
	device.Store(&name)
	// Connections that wait for reuse are bound to the previous one.
	http.DefaultTransport.(*http.Transport).CloseIdleConnections()
}

// Device returns the selected device.
func Device() string {
	if d := device.Load(); d != nil {
		return *d
	}
	return ""
}

// Bind makes a socket use a device. It does nothing if that is empty.
func Bind(c syscall.RawConn, device string) error {
	if device == "" {
		return nil
	}
	var err error
	return errors.Join(c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), device) }), err)
}

// Dialer returns a dialer for the router's own management: names, downloads,
// certificates.
func Dialer() *net.Dialer { return dialer(Device) }

// DialerIn returns a dialer that uses a given device, "" for none. Names are
// still looked up like everywhere else.
func DialerIn(device string) *net.Dialer { return dialer(func() string { return device }) }

// transports has an HTTP transport per device, so that connections are reused.
var transports sync.Map

// Transport returns the HTTP transport that uses a given device, "" for none.
func Transport(device string) http.RoundTripper {
	if t, ok := transports.Load(device); ok {
		return t.(*http.Transport)
	}
	n := http.DefaultTransport.(*http.Transport).Clone()
	n.DialContext = DialerIn(device).DialContext
	t, _ := transports.LoadOrStore(device, n)
	return t.(*http.Transport)
}

func dialer(device func() string) *net.Dialer {
	return &net.Dialer{Timeout: 15 * time.Second, Resolver: Resolver, Control: func(network, address string, c syscall.RawConn) error {
		if h, _, _ := net.SplitHostPort(address); net.ParseIP(h).IsLoopback() {
			return nil
		}
		return Bind(c, device())
	}}
}

// ErrInternal is returned for addresses that a download may not come from.
var ErrInternal = errors.New("the address belongs to this router or is only valid on one link")

// Elsewhere returns a dialer like Dialer for addresses that a request names. It
// refuses the router itself, whose services may trust their neighbors, and
// link-local addresses, where providers offer secrets of the machine.
func Elsewhere() *net.Dialer {
	d := Dialer()
	bind := d.Control
	d.Control = func(network, address string, c syscall.RawConn) error {
		if err := elsewhere(address); err != nil {
			return err
		}
		return bind(network, address, c)
	}
	return d
}

func elsewhere(address string) error {
	a, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	ip := a.Addr().Unmap().WithZone("")
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return ErrInternal
	}
	own, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	for _, o := range own {
		if p, err := netip.ParsePrefix(o.String()); err == nil && p.Addr().Unmap() == ip {
			return ErrInternal
		}
	}
	return nil
}

// Resolver looks up names.
var Resolver = &net.Resolver{PreferGo: true}

// servers replace those of /etc/resolv.conf, which belongs to the runtime in a
// container.
var servers atomic.Pointer[[]string]

// next takes turns, so that an attempt after a failure asks another server.
var next atomic.Uint32

// SetServers selects the DNS servers by address. Without any, those of
// /etc/resolv.conf are used.
func SetServers(addresses []string) { servers.Store(&addresses) }

func server(address string) string {
	l := servers.Load()
	if l == nil || len(*l) == 0 {
		return address
	}
	return net.JoinHostPort((*l)[int(next.Add(1)-1)%len(*l)], "53")
}

// Install makes the standard library use this package.
func Install() {
	Resolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		return Dialer().DialContext(ctx, network, server(address))
	}
	net.DefaultResolver = Resolver
	http.DefaultTransport.(*http.Transport).DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return Dialer().DialContext(ctx, network, address)
	}
}
