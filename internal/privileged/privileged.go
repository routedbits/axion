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

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/hardware"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/platform"
)

const (
	maxRequest = 4 << 10
	maxImage   = 1 << 30
)

type request struct {
	Slot string `json:"slot,omitempty"`
	Disk string `json:"disk,omitempty"`
	Name string `json:"name,omitempty"`
	Baud int    `json:"baud,omitempty"`
	// Of a DNS server.
	Instance string `json:"instance,omitempty"`
	Memory   int    `json:"memory,omitempty"`
}

type failure struct {
	Error string `json:"error"`
}

// known are the errors that a caller tells apart.
var known = []error{image.ErrNoSlot, image.ErrNotInstalled, platform.ErrContainer, platform.ErrNoBinding}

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
	handle("serials", func(request) (any, error) { return s.Serials() })
	handle("dns-running", func(request) (any, error) { return s.RunningDNS() })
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
	return mux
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
	return &Client{http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}}}}
}

func (c *Client) send(path string, body io.Reader, out any) error {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://root/"+path, body)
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
	d := json.NewDecoder(resp.Body)
	if resp.StatusCode == http.StatusOK {
		return d.Decode(out)
	}
	var f failure
	if err := d.Decode(&f); err != nil {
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

// Serials implements platform.System.
func (c *Client) Serials() (hardware.Serials, error) {
	return call[hardware.Serials](c, "serials", request{})
}
