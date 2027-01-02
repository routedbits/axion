// Package privileged connects the daemon, which runs without root, to the
// small process that has kept it. Both are the same program.
package privileged

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/hardware"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/nat64"
	"github.com/routedbits/axion/internal/platform"
	"github.com/routedbits/axion/internal/speedtest"
)

const (
	maxRequest = 4 << 10
	maxImage   = 1 << 30
	writeTime  = 10 * time.Second // for a part of an answer
)

type request struct {
	Slot string `json:"slot,omitempty"`
	Disk string `json:"disk,omitempty"`
	Name string `json:"name,omitempty"`
	Baud int    `json:"baud,omitempty"`
	// Of a DNS server.
	Instance string `json:"instance,omitempty"`
	Memory   int    `json:"memory,omitempty"`
	// Of NAT64.
	Translation nat64.Options `json:"translation,omitzero"`
	Idle        time.Duration `json:"idle,omitempty"`
}

type failure struct {
	Error string `json:"error"`
}

// known are the errors that a caller tells apart.
var known = []error{image.ErrNoSlot, image.ErrNotInstalled, platform.ErrContainer, platform.ErrNoBinding, speedtest.ErrBusy}

// Handler serves the operations of a system. There are no others, whatever
// the daemon asks for.
func Handler(s platform.System) http.Handler {
	mux := http.NewServeMux()
	handle := func(name string, f func(r request) (any, error)) {
		mux.HandleFunc("POST /"+name, func(w http.ResponseWriter, r *http.Request) {
			var q request
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequest)).Decode(&q); err != nil {
				answer(w, nil, err)
				return
			}
			v, err := f(q)
			answer(w, v, err)
		})
	}
	handle("slots", func(request) (any, error) { return s.Slots() })
	handle("boot", func(r request) (any, error) { return s.BootSlot(r.Slot) })
	handle("rollback", func(request) (any, error) { return s.RollbackSoftware() })
	handle("confirmed", func(request) (any, error) { return s.Confirmed() })
	handle("confirm", func(request) (any, error) { return nil, s.Confirm() })
	handle("install", func(r request) (any, error) { return s.Install(context.Background(), r.Disk) })
	handle("reboot", func(request) (any, error) { return nil, s.Reboot() })
	handle("poweroff", func(request) (any, error) { return nil, s.PowerOff() })
	handle("hostname", func(r request) (any, error) { return nil, s.SetHostname(r.Name) })
	handle("serial", func(r request) (any, error) { return nil, s.SetSerialSpeed(r.Baud) })
	handle("freeze", func(request) (any, error) { return s.Freeze() })
	handle("thaw", func(request) (any, error) { return s.Thaw() })
	handle("dns-prepare", func(r request) (any, error) { return nil, s.PrepareDNS(r.Name) })
	handle("dns-start", func(r request) (any, error) { return nil, s.StartDNS(r.Name, r.Instance, r.Memory) })
	handle("dns-stop", func(r request) (any, error) { return nil, s.StopDNS(r.Name) })
	handle("speed-server-ended", func(request) (any, error) { return nil, s.AwaitSpeedServer() })
	handle("serials", func(request) (any, error) { return s.Serials() })
	handle("dns-running", func(request) (any, error) { return s.RunningDNS() })
	handle("nat64-start", func(r request) (any, error) { return nil, s.StartNAT64(r.Translation) })
	handle("nat64-stop", func(request) (any, error) { return nil, s.StopNAT64() })
	handle("nat64-forget", func(r request) (any, error) { return s.ForgetNAT64(r.Idle) })
	handle("nat64-clients", func(request) (any, error) { return s.NAT64Clients() })
	mux.HandleFunc("POST /upgrade", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		stage, err := strconv.ParseBool(q.Get("stage"))
		if err != nil {
			answer(w, nil, err)
			return
		}
		body := http.MaxBytesReader(w, r.Body, maxImage)
		m, err := s.Upgrade(body, api.UpgradeOptions{SHA256: q.Get("sha256"), Stage: stage})
		// The other side only reads the answer when it has sent everything.
		_, _ = io.Copy(io.Discard, body)
		answer(w, m, err)
	})
	mux.HandleFunc("POST /speed-test", func(w http.ResponseWriter, r *http.Request) { follow(w, r, s.RunSpeedTest) })
	mux.HandleFunc("POST /speed-server", func(w http.ResponseWriter, r *http.Request) { follow(w, r, s.RunSpeedServer) })
	return mux
}

// follow sends what a program writes while it runs.
func follow[T any](w http.ResponseWriter, r *http.Request, run func(context.Context, T, io.Writer) error) {
	var o T
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequest)).Decode(&o); err != nil {
		answer(w, nil, err)
		return
	}
	out := &live{w: w, c: http.NewResponseController(w)}
	defer func() { _ = out.c.SetWriteDeadline(time.Time{}) }() // the connection is used again
	// The context ends when the daemon closes the connection.
	if err := run(r.Context(), o, out); err != nil {
		if out.written {
			panic(http.ErrAbortHandler) // so that the daemon sees that the rest is missing
		}
		answer(w, nil, err)
	}
}

// live is an answer that is sent while it is written.
type live struct {
	w       http.ResponseWriter
	c       *http.ResponseController
	written bool
}

func (l *live) Write(b []byte) (int, error) {
	l.written = true
	// A daemon that does not read must not keep the program.
	if err := l.c.SetWriteDeadline(time.Now().Add(writeTime)); err != nil {
		return 0, err
	}
	n, err := l.w.Write(b)
	return n, errors.Join(err, l.c.Flush())
}

func answer(w http.ResponseWriter, v any, err error) {
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		v = failure{err.Error()}
	}
	_ = json.NewEncoder(w).Encode(v) // the daemon is gone if this fails
}

// Serve answers requests until the listener is closed.
func Serve(l net.Listener, s platform.System, log *slog.Logger) error {
	// No time limits: an image takes as long as the network needs for it.
	srv := &http.Server{Handler: Handler(s), ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug)} //nolint:gosec // only the daemon can connect
	return srv.Serve(l)
}

// Client implements platform.System with the process behind a socket.
type Client struct{ http http.Client }

// Dial returns a client. It connects when it is used.
func Dial(socket string) *Client {
	// not outbound: a socket on this machine
	return &Client{http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}}}}
}

func (c *Client) send(path string, body io.Reader, out any) error {
	return c.ask(context.Background(), path, body, func(r io.Reader) error { return json.NewDecoder(r).Decode(out) })
}

func (c *Client) ask(ctx context.Context, path string, body io.Reader, read func(io.Reader) error) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://root/"+path, body)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err // without the address, which means nothing to anybody
		}
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusOK {
		return read(resp.Body)
	}
	var f failure
	if err := json.NewDecoder(resp.Body).Decode(&f); err != nil {
		return fmt.Errorf("the privileged process answers %s", resp.Status)
	}
	for _, k := range known {
		if f.Error == k.Error() {
			return k
		}
	}
	return errors.New(f.Error)
}

func call[T any](c *Client, path string, r request) (out T, err error) {
	b, err := json.Marshal(r)
	if err != nil {
		return out, err
	}
	err = c.send(path, bytes.NewReader(b), &out)
	return out, err
}

func (c *Client) do(path string, r request) error {
	_, err := call[any](c, path, r)
	return err
}

// Slots implements platform.System.
func (c *Client) Slots() ([]image.Slot, error) { return call[[]image.Slot](c, "slots", request{}) }

// Upgrade implements platform.System.
func (c *Client) Upgrade(r io.Reader, o api.UpgradeOptions) (*image.Manifest, error) {
	q := url.Values{"sha256": {o.SHA256}, "stage": {strconv.FormatBool(o.Stage)}}
	var m *image.Manifest
	// Not the reader itself, whose Close belongs to the caller.
	err := c.send("upgrade?"+q.Encode(), io.MultiReader(r), &m)
	return m, err
}

// BootSlot implements platform.System.
func (c *Client) BootSlot(slot string) (*image.Manifest, error) {
	return call[*image.Manifest](c, "boot", request{Slot: slot})
}

// RollbackSoftware implements platform.System.
func (c *Client) RollbackSoftware() (*image.Manifest, error) {
	return call[*image.Manifest](c, "rollback", request{})
}

// Confirmed implements platform.System.
func (c *Client) Confirmed() (bool, error) { return call[bool](c, "confirmed", request{}) }

// Confirm implements platform.System.
func (c *Client) Confirm() error { return c.do("confirm", request{}) }

// Install implements platform.System.
func (c *Client) Install(_ context.Context, disk string) (*image.Manifest, error) {
	return call[*image.Manifest](c, "install", request{Disk: disk})
}

// Reboot implements platform.System.
func (c *Client) Reboot() error { return c.do("reboot", request{}) }

// PowerOff implements platform.System.
func (c *Client) PowerOff() error { return c.do("poweroff", request{}) }

// SetHostname implements platform.System.
func (c *Client) SetHostname(name string) error { return c.do("hostname", request{Name: name}) }

// SetSerialSpeed implements platform.System.
func (c *Client) SetSerialSpeed(baud int) error { return c.do("serial", request{Baud: baud}) }

// Freeze implements platform.System.
func (c *Client) Freeze() (int, error) { return call[int](c, "freeze", request{}) }

// Thaw implements platform.System.
func (c *Client) Thaw() (int, error) { return call[int](c, "thaw", request{}) }

// PrepareDNS implements platform.System.
func (c *Client) PrepareDNS(name string) error { return c.do("dns-prepare", request{Name: name}) }

// StartDNS implements platform.System.
func (c *Client) StartDNS(name, instance string, memory int) error {
	return c.do("dns-start", request{Name: name, Instance: instance, Memory: memory})
}

// StopDNS implements platform.System.
func (c *Client) StopDNS(name string) error { return c.do("dns-stop", request{Name: name}) }

// RunningDNS implements platform.System.
func (c *Client) RunningDNS() ([]string, error) { return call[[]string](c, "dns-running", request{}) }

// RunSpeedTest implements platform.System.
func (c *Client) RunSpeedTest(ctx context.Context, o speedtest.Options, w io.Writer) error {
	return c.follow(ctx, "speed-test", o, w)
}

// RunSpeedServer implements platform.System.
func (c *Client) RunSpeedServer(ctx context.Context, o speedtest.ServerOptions, w io.Writer) error {
	return c.follow(ctx, "speed-server", o, w)
}

// AwaitSpeedServer implements platform.System.
func (c *Client) AwaitSpeedServer() error { return c.do("speed-server-ended", request{}) }

func (c *Client) follow(ctx context.Context, path string, options any, w io.Writer) error {
	b, err := json.Marshal(options)
	if err != nil {
		return err
	}
	return c.ask(ctx, path, bytes.NewReader(b), func(r io.Reader) error {
		_, err := io.Copy(w, r)
		return err
	})
}

// Serials implements platform.System.
func (c *Client) Serials() (hardware.Serials, error) {
	return call[hardware.Serials](c, "serials", request{})
}

// StartNAT64 implements platform.System.
func (c *Client) StartNAT64(o nat64.Options) error {
	return c.do("nat64-start", request{Translation: o})
}

// StopNAT64 implements platform.System.
func (c *Client) StopNAT64() error { return c.do("nat64-stop", request{}) }

// ForgetNAT64 implements platform.System.
func (c *Client) ForgetNAT64(idle time.Duration) (nat64.Status, error) {
	return call[nat64.Status](c, "nat64-forget", request{Idle: idle})
}

// NAT64Clients implements platform.System.
func (c *Client) NAT64Clients() ([]nat64.Client, error) {
	return call[[]nat64.Client](c, "nat64-clients", request{})
}
