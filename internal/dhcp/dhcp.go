// Package dhcp gets addresses for interfaces with the DHCP clients of BusyBox.
// They speak the protocol and report what happens to this package, which
// changes the interface.
package dhcp

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/routedbits/axion/internal/supervise"
)

// Client is an interface that needs an address.
type Client struct {
	Interface string
	Instance  string
	V6        bool
}

func (c Client) String() string {
	return c.Interface + map[bool]string{false: " (IPv4)", true: " (IPv6)"}[c.V6]
}

// Route is a route from a server.
type Route struct {
	Destination netip.Prefix `json:"destination"`
	// Gateway is invalid for destinations on the link itself.
	Gateway netip.Addr `json:"gateway,omitzero"`
}

// Lease is what a server has assigned.
type Lease struct {
	Interface string       `json:"interface"`
	Instance  string       `json:"instance,omitempty"`
	Address   netip.Prefix `json:"address"`
	Routes    []Route      `json:"routes,omitempty"`
	DNS       []netip.Addr `json:"dns,omitempty"`
	Server    string       `json:"server,omitempty"`
	Expires   time.Time    `json:"expires"`
}

// Net is the part of the kernel that this package needs.
type Net interface {
	// Dynamic lists the addresses with a limited lifetime.
	Dynamic(name string) ([]netip.Prefix, error)
	SetLease(l Lease) error
	// DropLease removes the address and its routes.
	DropLease(l Lease) error
}

// Manager runs the clients.
type Manager struct {
	Net    Net
	Socket string // where the clients report to
	Log    *slog.Logger
	// Changed is called when the name servers have changed.
	Changed func()
	// Command returns the client to run. Replaced in tests.
	Command func(ctx context.Context, c Client, args ...string) *exec.Cmd
	Parts   *supervise.Supervisor

	mu      sync.Mutex
	running map[Client]*run
}

type run struct {
	stop  func() // and waits
	lease *Lease
}

// retry is the pause before a client that ended is started again.
var retry = 5 * time.Second

// environment tells the program started by a client where to report to.
const environment = "AXION_DHCP_SOCKET"

// Event is a report of a client.
type event struct {
	Kind string            `json:"kind"`
	Vars map[string]string `json:"vars"`
}

// Report passes on an event if this process was started by a client.
func Report(args, env []string) (done bool, err error) {
	e := event{Vars: map[string]string{}}
	socket := ""
	for _, v := range env {
		name, value, _ := strings.Cut(v, "=")
		if name == environment {
			socket = value
		}
		switch name {
		case "interface", "ip", "mask", "router", "dns", "staticroutes", "lease", "serverid", "ipv6":
			e.Vars[name] = value
		}
	}
	if socket == "" {
		return false, nil
	}
	if len(args) != 2 {
		return true, errors.New("the DHCP client did not name the event")
	}
	e.Kind = args[1]
	b, err := json.Marshal(e)
	if err != nil {
		return true, err
	}
	c, err := net.Dial("unixgram", socket)
	if err != nil {
		return true, err
	}
	_, err = c.Write(b)
	return true, errors.Join(err, c.Close())
}

func clientCommand(ctx context.Context, c Client, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, map[bool]string{false: "udhcpc", true: "udhcpc6"}[c.V6], args...)
}

// Run receives the reports until ctx ends.
func (m *Manager) Run(ctx context.Context) error {
	if err := os.Remove(m.Socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l, err := net.ListenPacket("unixgram", m.Socket)
	if err != nil {
		return err
	}
	defer context.AfterFunc(ctx, func() { _ = l.Close() })()
	defer func() { _ = l.Close() }()
	buf := make([]byte, 64<<10)
	for {
		n, _, err := l.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		var e event
		if err := json.Unmarshal(buf[:n], &e); err != nil {
			m.Log.Warn("report of a DHCP client is not readable", "error", err)
			continue
		}
		done := supervise.Busy(ctx)
		m.handle(e)
		done()
	}
}

// Set starts and stops clients. Those that stay are not disturbed.
func (m *Manager) Set(clients []Client) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.running == nil {
		m.running = map[Client]*run{}
	}
	err := m.stop(func(c Client) bool { return !slices.Contains(clients, c) })
	for _, c := range clients {
		if m.running[c] == nil {
			m.running[c] = &run{stop: m.Parts.Go(context.Background(), supervise.Part{
				Name: map[bool]string{false: "dhcp:", true: "dhcp6:"}[c.V6] + c.Interface,
				Help: "Address from a DHCP server",
				Run:  func(ctx context.Context) error { return m.keep(ctx, c) },
			}).Stop}
		}
	}
	return err
}

// Stop stops the clients of some interfaces, until Set starts them again.
func (m *Manager) Stop(match func(name string) bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stop(func(c Client) bool { return match(c.Interface) })
}

func (m *Manager) stop(match func(Client) bool) error {
	var errs []error
	for c, r := range m.running {
		if match(c) {
			r.stop() // it does not wait for the lock
			if r.lease != nil {
				errs = append(errs, m.Net.DropLease(*r.lease))
			}
			delete(m.running, c)
		}
	}
	return errors.Join(errs...)
}

// keep keeps a client running.
func (m *Manager) keep(ctx context.Context, c Client) error {
	// The kernel ends the client together with this thread, in case the whole
	// process crashes.
	runtime.LockOSThread()
	self, err := os.Executable()
	if err != nil {
		return err
	}
	command := m.Command
	if command == nil {
		command = clientCommand
	}
	for {
		args := []string{"-f", "-i", c.Interface, "-s", self, "-t", "3", "-A", "10"}
		if c.V6 {
			args = append(args, "-O", "dns")
		} else {
			host, _ := os.Hostname() // optional
			args = append(args, "-O", "staticroutes", "-x", "hostname:"+host)
		}
		// After a restart of this daemon the address is still in use.
		if old, _ := m.Net.Dynamic(c.Interface); !c.V6 {
			for _, p := range old {
				if p.Addr().Is4() {
					args = append(args, "-r", p.Addr().String())
					break
				}
			}
		}
		cmd := command(ctx, c, args...)
		cmd.Env = append(os.Environ(), environment+"="+m.Socket)
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 2 * time.Second
		cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
		var out tail
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		if ctx.Err() != nil {
			return nil
		}
		m.Log.Warn("the DHCP client ended, starting it again", "client", c.String(), "error", err, "output", lastLine(string(out)))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(retry):
		}
	}
}

// tail keeps the end of what is written. Clients run for months.
type tail []byte

const maxTail = 1 << 10

func (t *tail) Write(b []byte) (int, error) {
	*t = append(*t, b...)
	if n := len(*t) - maxTail; n > 0 {
		*t = append((*t)[:0], (*t)[n:]...)
	}
	return len(b), nil
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

func (m *Manager) handle(e event) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var c Client
	var r *run
	for have, x := range m.running {
		// Both clients name events alike. Only an address tells them apart,
		// so nothing depends on the family of the others.
		if have.Interface == e.Vars["interface"] && have.V6 == (e.Vars["ipv6"] != "") {
			c, r = have, x
		}
	}
	switch e.Kind {
	case "bound", "renew":
	case "leasefail", "nak":
		m.Log.Warn("no DHCP lease", "interface", e.Vars["interface"], "reason", e.Kind)
		return
	default:
		// "deconfig" comes at every start of the client, also when the address
		// of the time before is still good. The kernel removes addresses
		// when their time is over.
		return
	}
	if r == nil {
		return // just stopped
	}
	l, err := parse(c, e.Vars, time.Now())
	if err != nil {
		m.Log.Error("DHCP lease is not usable", "client", c.String(), "error", err)
		return
	}
	old := r.lease
	if old != nil && old.Address != l.Address {
		if err := m.Net.DropLease(*old); err != nil {
			m.Log.Warn("cannot remove the previous DHCP lease", "client", c.String(), "error", err)
		}
	}
	if err := m.Net.SetLease(l); err != nil {
		m.Log.Error("cannot apply the DHCP lease", "client", c.String(), "error", err)
		return
	}
	r.lease = &l
	if old == nil || old.Address != l.Address {
		m.Log.Info("DHCP lease", "client", c.String(), "address", l.Address.String(), "server", l.Server, "expires", l.Expires)
	}
	if (old == nil && len(l.DNS) > 0 || old != nil && !slices.Equal(old.DNS, l.DNS)) && m.Changed != nil {
		supervise.Go("dhcp", m.Changed) // it may call Set
	}
}

// parse reads the variables of an event.
func parse(c Client, v map[string]string, now time.Time) (Lease, error) {
	l := Lease{Interface: c.Interface, Instance: c.Instance, Server: v["serverid"]}
	seconds, err := strconv.ParseUint(cmp.Or(v["lease"], "3600"), 10, 32)
	if err != nil {
		return l, fmt.Errorf("lease time: %w", err)
	}
	l.Expires = now.Add(time.Duration(seconds) * time.Second).Truncate(time.Second)
	for _, s := range strings.Fields(v["dns"]) {
		if a, err := netip.ParseAddr(s); err == nil && usable(a, a.Is4()) == nil {
			l.DNS = append(l.DNS, a)
		}
	}
	if c.V6 {
		a, _, _ := strings.Cut(v["ipv6"], "/")
		addr, err := netip.ParseAddr(a)
		if err != nil {
			return l, err
		}
		l.Address = netip.PrefixFrom(addr, 128) // routes come from router advertisements
		return l, usable(addr, false)
	}
	addr, err := netip.ParseAddr(v["ip"])
	if err != nil {
		return l, err
	}
	bits, err := strconv.Atoi(cmp.Or(v["mask"], "32"))
	if err != nil || bits < 1 || bits > 32 {
		return l, fmt.Errorf("mask %q", v["mask"])
	}
	l.Address = netip.PrefixFrom(addr, bits)
	if l.Routes, err = routes(v); err != nil {
		return l, err
	}
	return l, usable(addr, true)
}

func usable(a netip.Addr, v4 bool) error {
	// With a zone, or as IPv4 in IPv6, an address equals none of the special ones.
	if a.Is4() != v4 || a.Is4In6() || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() {
		return fmt.Errorf("the server offered the address %s", a)
	}
	return nil
}

// routes returns the classless routes. The router option only counts if there
// are none (RFC 3442).
func routes(v map[string]string) (out []Route, err error) {
	add := func(destination, gateway string) {
		d, derr := netip.ParsePrefix(destination)
		g, gerr := netip.ParseAddr(gateway)
		if err = errors.Join(err, derr, gerr); err == nil {
			if g.IsUnspecified() {
				g = netip.Addr{}
			}
			out = append(out, Route{d.Masked(), g})
		}
	}
	if f := strings.Fields(v["staticroutes"]); len(f) > 1 {
		for ; len(f) > 1; f = f[2:] {
			add(f[0], f[1])
		}
		return out, err
	}
	if f := strings.Fields(v["router"]); len(f) > 0 {
		add("0.0.0.0/0", f[0])
	}
	return out, err
}

// Leases returns the current leases.
func (m *Manager) Leases() []Lease {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Lease{}
	for _, r := range m.running {
		if r.lease != nil {
			out = append(out, *r.lease)
		}
	}
	slices.SortFunc(out, func(a, b Lease) int {
		return cmp.Or(cmp.Compare(a.Interface, b.Interface), a.Address.Addr().Compare(b.Address.Addr()))
	})
	return out
}

// DNS returns the name servers of an instance.
func (m *Manager) DNS(instance string) (out []string) {
	for _, l := range m.Leases() {
		if l.Instance != instance {
			continue
		}
		for _, a := range l.DNS {
			if !slices.Contains(out, a.String()) {
				out = append(out, a.String())
			}
		}
	}
	return out
}
