// Package guest talks to the hypervisor when the router is a virtual machine:
// the protocol of the QEMU guest agent, and the power button.
//
// Only what is harmless is possible. In the protocol the host may also run
// programs, read files and set passwords; there is no code for that here.
package guest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/netif"
)

const (
	channel = "org.qemu.guest_agent.0"

	maxRequest = 16 << 10
	// The channel cannot be waited for while the host has not opened it.
	pause     = 200 * time.Millisecond
	writeTime = 5 * time.Second
	maxRefuse = 16 // names of unknown requests to remember
)

// Options say what the host may not do.
type Options struct {
	Disabled    bool
	NoShutdown  bool
	NoAddresses bool
	NoFreeze    bool
}

// Identity is what the host may know about the system.
type Identity struct{ Hostname, Version, Kernel string }

// Machine is what the agent works with.
type Machine struct {
	Identity func() (Identity, error)
	Links    func() ([]netif.Link, error)
	Reboot   func() error
	PowerOff func() error
	// Freeze lets no more data get to the disk, Thaw ends that. They return
	// the number of file systems.
	Freeze func() (int, error)
	Thaw   func() (int, error)
}

// Request is a kind of request from the host.
type Request struct {
	Name    string    `json:"name"`
	Count   uint64    `json:"count"`
	Last    time.Time `json:"last"`
	Refused bool      `json:"refused"`
}

// Permissions are what the host may do.
type Permissions struct {
	Identity  bool `json:"identity"` // host name and version
	Addresses bool `json:"addresses"`
	Shutdown  bool `json:"shutdown"`
	Freeze    bool `json:"freeze"`
}

// Status is the state of the agent.
type Status struct {
	Virtual    bool        `json:"virtual"`
	Machine    string      `json:"machine,omitempty"` // as it calls itself
	Offered    bool        `json:"offered"`           // by the host
	Enabled    bool        `json:"enabled"`
	Allowed    Permissions `json:"allowed"`
	Requests   []Request   `json:"requests"`
	LastFreeze time.Time   `json:"last_freeze,omitzero"`
	Problem    string      `json:"problem,omitempty"`
}

// Agent answers the host.
type Agent struct {
	Sys, Dev, Proc string // /sys, /dev, /proc
	Machine        Machine
	Log            *slog.Logger
	// Unavailable, if set, is why there is no agent here.
	Unavailable string

	mu         sync.Mutex
	options    Options
	requests   map[string]*Request
	lastFreeze time.Time
	problem    string
}

// Configure sets what the host may do.
func (a *Agent) Configure(o Options) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.options = o
}

func (a *Agent) current() Options {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.options
}

func read(parts ...string) string {
	b, _ := os.ReadFile(filepath.Join(parts...)) // not every machine has every file
	return strings.TrimSpace(string(b))
}

// Channel returns the device that leads to the host, or "".
func Channel(sys, dev string) string {
	names, _ := filepath.Glob(filepath.Join(sys, "class/virtio-ports/*/name")) // the pattern is valid
	for _, n := range names {
		if read(n) == channel {
			return filepath.Join(dev, filepath.Base(filepath.Dir(n)))
		}
	}
	return ""
}

// Status returns the state of the agent.
func (a *Agent) Status() Status {
	if a.Unavailable != "" {
		return Status{Problem: a.Unavailable, Requests: []Request{}}
	}
	s := Status{
		Offered: Channel(a.Sys, a.Dev) != "", Requests: []Request{},
		Virtual: slices.Contains(strings.Fields(read(a.Proc, "cpuinfo")), "hypervisor"),
		Machine: strings.TrimSpace(read(a.Sys, "class/dmi/id/sys_vendor") + " " + read(a.Sys, "class/dmi/id/product_name")),
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if o := a.options; !o.Disabled {
		s.Enabled = true
		s.Allowed = Permissions{Identity: true, Addresses: !o.NoAddresses, Shutdown: !o.NoShutdown, Freeze: !o.NoFreeze}
	}
	for _, name := range slices.Sorted(maps.Keys(a.requests)) {
		s.Requests = append(s.Requests, *a.requests[name])
	}
	s.LastFreeze, s.Problem = a.lastFreeze, a.problem
	return s
}

func (a *Agent) setProblem(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	text := ""
	if err != nil {
		text = err.Error()
	}
	if text != a.problem && text != "" {
		a.Log.Warn("the guest agent does not work", "error", text)
	}
	a.problem = text
}

// Run answers requests until ctx ends. Without a channel it has nothing to do.
func (a *Agent) Run(ctx context.Context) {
	dev := Channel(a.Sys, a.Dev)
	if dev == "" {
		return
	}
	for ctx.Err() == nil {
		if !a.current().Disabled {
			a.setProblem(a.session(ctx, dev))
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

// session serves the channel until something fails or the agent is disabled.
func (a *Agent) session(ctx context.Context, dev string) error {
	f, err := os.OpenFile(dev, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	defer context.AfterFunc(ctx, func() { _ = f.Close() })()
	a.setProblem(nil)
	a.Log.Info("the host can use the guest agent")
	var s scanner
	buf := make([]byte, 4096)
	for ctx.Err() == nil && !a.current().Disabled {
		_ = f.SetReadDeadline(time.Now().Add(time.Second)) // to look at the options
		n, err := f.Read(buf)
		for _, request := range s.add(buf[:n]) {
			answer := a.handle(request)
			if answer == nil {
				continue
			}
			_ = f.SetWriteDeadline(time.Now().Add(writeTime))
			if _, err := f.Write(answer); err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
				return err
			}
		}
		switch {
		case errors.Is(err, io.EOF): // nobody is there
			select {
			case <-ctx.Done():
			case <-time.After(pause):
			}
		case err != nil && !errors.Is(err, os.ErrDeadlineExceeded) && ctx.Err() == nil:
			return err
		}
	}
	return nil
}

// scanner finds JSON objects in what the host sends. They need not end with a
// new line.
type scanner struct {
	object          []byte
	depth           int
	quoted, escaped bool
}

// add returns the objects that are complete with b.
func (s *scanner) add(b []byte) (out [][]byte) {
	for _, c := range b {
		// The host sends this byte, which is not in any text, to start anew.
		if c == 0xff || len(s.object) >= maxRequest {
			*s = scanner{}
			continue
		}
		if s.depth == 0 && c != '{' {
			continue
		}
		s.object = append(s.object, c)
		switch {
		case s.escaped:
			s.escaped = false
		case s.quoted:
			s.escaped, s.quoted = c == '\\', c != '"'
		case c == '"':
			s.quoted = true
		case c == '{':
			s.depth++
		case c == '}':
			if s.depth--; s.depth == 0 {
				out = append(out, s.object)
				*s = scanner{}
			}
		}
	}
	return out
}

type refusal struct{ class, text string }

func (r refusal) Error() string { return r.text }

// errSilent is returned by requests that the protocol does not answer if they
// succeed.
var errSilent = errors.New("no answer")

type command struct {
	run func(a *Agent, args json.RawMessage) (any, error)
	// allowed tells whether the options permit it, nil if they always do.
	allowed func(Options) bool
	quiet   bool // has no answer if it succeeds
}

func mayShutdown(o Options) bool { return !o.NoShutdown }
func mayFreeze(o Options) bool   { return !o.NoFreeze }

func commands() map[string]command {
	echo := func(_ *Agent, args json.RawMessage) (any, error) {
		var q struct{ ID int64 }
		err := json.Unmarshal(args, &q)
		return q.ID, err
	}
	return map[string]command{
		"guest-ping":           {run: func(*Agent, json.RawMessage) (any, error) { return struct{}{}, nil }},
		"guest-sync":           {run: echo},
		"guest-sync-delimited": {run: echo},
		"guest-info":           {run: (*Agent).info},
		"guest-get-host-name": {run: func(a *Agent, _ json.RawMessage) (any, error) {
			i, err := a.Machine.Identity()
			return map[string]string{"host-name": i.Hostname}, err
		}},
		"guest-get-osinfo": {run: func(a *Agent, _ json.RawMessage) (any, error) {
			i, err := a.Machine.Identity()
			return map[string]string{
				"id": "axion", "name": "axion", "pretty-name": "axion " + i.Version, "version": i.Version, "version-id": i.Version,
				"kernel-release": i.Kernel, "machine": "x86_64",
			}, err
		}},
		"guest-get-time": {run: func(*Agent, json.RawMessage) (any, error) { return time.Now().UnixNano(), nil }},
		"guest-get-timezone": {run: func(*Agent, json.RawMessage) (any, error) {
			return map[string]any{"zone": "UTC", "offset": 0}, nil
		}},
		"guest-network-get-interfaces": {run: (*Agent).interfaces, allowed: func(o Options) bool { return !o.NoAddresses }},
		"guest-shutdown":               {run: (*Agent).shutdown, allowed: mayShutdown, quiet: true},
		"guest-fsfreeze-status": {run: func(a *Agent, _ json.RawMessage) (any, error) {
			a.mu.Lock()
			defer a.mu.Unlock()
			if !a.lastFreeze.IsZero() && time.Since(a.lastFreeze) < FreezeLimit {
				return "frozen", nil
			}
			return "thawed", nil
		}, allowed: mayFreeze},
		"guest-fsfreeze-freeze":      {run: (*Agent).freeze, allowed: mayFreeze},
		"guest-fsfreeze-freeze-list": {run: (*Agent).freeze, allowed: mayFreeze},
		"guest-fsfreeze-thaw":        {run: (*Agent).thaw, allowed: mayFreeze},
	}
}

// FreezeLimit is how long the disk stays frozen if the host does not end it.
// Whoever wants to save a configuration waits meanwhile.
const FreezeLimit = 10 * time.Second

// handle returns the answer to a request, or nil if there is none.
func (a *Agent) handle(b []byte) []byte {
	var q struct {
		Execute   string          `json:"execute"`
		Arguments json.RawMessage `json:"arguments"`
		ID        json.RawMessage `json:"id"`
	}
	answer := map[string]any{}
	err := json.Unmarshal(b, &q)
	if err != nil {
		err = refusal{"GenericError", "this is not a request"}
	} else {
		if len(q.ID) > 0 {
			answer["id"] = q.ID
		}
		if len(q.Arguments) == 0 {
			q.Arguments = json.RawMessage("{}")
		}
		answer["return"], err = a.execute(q.Execute, q.Arguments)
	}
	if errors.Is(err, errSilent) {
		return nil
	}
	if err != nil {
		class := "GenericError"
		var r refusal
		if errors.As(err, &r) {
			class = r.class
		}
		delete(answer, "return")
		answer["error"] = map[string]string{"class": class, "desc": err.Error()}
	}
	out, err := json.Marshal(answer)
	if err != nil {
		return nil // not with these types
	}
	if q.Execute == "guest-sync-delimited" {
		out = append([]byte{0xff}, out...)
	}
	return append(out, '\n')
}

func (a *Agent) execute(name string, args json.RawMessage) (any, error) {
	c, known := commands()[name]
	refused := !known || c.allowed != nil && !c.allowed(a.current())
	a.note(name, known, refused)
	if refused {
		return nil, refusal{"CommandNotFound", fmt.Sprintf("the command %.64q is not available", name)}
	}
	v, err := c.run(a, args)
	if err == nil && c.quiet {
		err = errSilent
	}
	return v, err
}

// note counts a request. Those that are unknown may have any name.
func (a *Agent) note(name string, known, refused bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.requests == nil {
		a.requests = map[string]*Request{}
	}
	if !known {
		name = strings.Map(func(r rune) rune {
			if r == '-' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
				return r
			}
			return '?'
		}, fmt.Sprintf("%.40s", name))
	}
	r := a.requests[name]
	if r == nil {
		if !known && len(a.requests) >= len(commands())+maxRefuse {
			return
		}
		r = &Request{Name: name}
		a.requests[name] = r
	}
	if refused && !r.Refused {
		a.Log.Warn("refused a request of the host", "request", name)
	}
	r.Count, r.Last, r.Refused = r.Count+1, time.Now(), refused
}

func (a *Agent) info(json.RawMessage) (any, error) {
	i, err := a.Machine.Identity()
	o := a.current()
	type entry struct {
		Name     string `json:"name"`
		Enabled  bool   `json:"enabled"`
		Response bool   `json:"success-response"`
	}
	list, all := []entry{}, commands()
	for _, name := range slices.Sorted(maps.Keys(all)) {
		c := all[name]
		list = append(list, entry{name, c.allowed == nil || c.allowed(o), !c.quiet})
	}
	return map[string]any{"version": i.Version, "supported_commands": list}, err
}

func (a *Agent) interfaces(json.RawMessage) (any, error) {
	type address struct {
		Address string `json:"ip-address"`
		Type    string `json:"ip-address-type"`
		Prefix  int    `json:"prefix"`
	}
	type entry struct {
		Name       string            `json:"name"`
		MAC        string            `json:"hardware-address,omitempty"`
		Addresses  []address         `json:"ip-addresses"`
		Statistics map[string]uint64 `json:"statistics"`
	}
	links, err := a.Machine.Links()
	out := []entry{}
	for _, l := range links {
		if l.Kind == netif.VRF {
			continue // not an interface for users
		}
		e := entry{Name: l.Name, MAC: l.MAC, Addresses: []address{}, Statistics: map[string]uint64{
			"rx-bytes": l.RxBytes, "rx-packets": l.RxPackets, "rx-errs": l.RxErrors, "rx-dropped": l.RxDropped,
			"tx-bytes": l.TxBytes, "tx-packets": l.TxPackets, "tx-errs": l.TxErrors, "tx-dropped": l.TxDropped,
		}}
		for _, p := range l.Addresses {
			e.Addresses = append(e.Addresses, address{p.Addr().WithZone("").String(), family(p.Addr()), p.Bits()})
		}
		out = append(out, e)
	}
	return out, err
}

func family(a netip.Addr) string {
	if a.Is4() {
		return "ipv4"
	}
	return "ipv6"
}

func (a *Agent) shutdown(args json.RawMessage) (any, error) {
	q := struct{ Mode string }{"powerdown"}
	if err := json.Unmarshal(args, &q); err != nil {
		return nil, err
	}
	switch q.Mode {
	case "powerdown", "halt":
		a.Log.Warn("the host turns this machine off")
		return nil, a.Machine.PowerOff()
	case "reboot":
		a.Log.Warn("the host restarts this machine")
		return nil, a.Machine.Reboot()
	}
	return nil, errors.New("mode must be powerdown, halt or reboot")
}

func (a *Agent) freeze(json.RawMessage) (any, error) {
	n, err := a.Machine.Freeze()
	if err != nil {
		a.Log.Warn("cannot stop writing to the disk for the host", "error", err)
		return nil, err
	}
	a.mu.Lock()
	a.lastFreeze = time.Now()
	a.mu.Unlock()
	a.Log.Info("the host has stopped writing to the disk, probably for a backup", "at_most", FreezeLimit)
	return n, nil
}

func (a *Agent) thaw(json.RawMessage) (any, error) {
	n, err := a.Machine.Thaw()
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	since := time.Since(a.lastFreeze)
	a.lastFreeze = time.Time{}
	a.mu.Unlock()
	if n > 0 {
		a.Log.Info("the disk can be written again", "after", since.Round(time.Millisecond))
	}
	return n, nil
}
