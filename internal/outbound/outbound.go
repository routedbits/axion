// Package outbound opens the connections of the router itself, such as those
// for DNS, downloads and telemetry. All of them can use a routing instance of
// their own for management.
package outbound

import (
	"context"
	"errors"
	"net"
	"net/http"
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

// Dialer returns a dialer for new connections.
func Dialer() *net.Dialer {
	return &net.Dialer{Timeout: 15 * time.Second, Resolver: Resolver, Control: func(network, address string, c syscall.RawConn) error {
		if h, _, _ := net.SplitHostPort(address); net.ParseIP(h).IsLoopback() {
			return nil
		}
		return Bind(c, Device())
	}}
}

// Resolver looks up names.
var Resolver = &net.Resolver{PreferGo: true}

// Install makes the standard library use this package.
func Install() {
	Resolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		return Dialer().DialContext(ctx, network, address)
	}
	net.DefaultResolver = Resolver
	http.DefaultTransport.(*http.Transport).DialContext = Resolver.Dial
}
