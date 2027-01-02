package api

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/backup"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/certs"
	"github.com/routedbits/axion/internal/clock"
	"github.com/routedbits/axion/internal/dyndns"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/probe"
	"github.com/routedbits/axion/internal/relay"
	"github.com/routedbits/axion/internal/speedtest"
	"github.com/routedbits/axion/internal/supervise"
	"github.com/routedbits/axion/internal/vrf"
)

const (
	defaultLogs   = 200
	maxLogs       = 10000
	lookupTimeout = 2 * time.Second
	resolveTime   = 5 * time.Second

	contentTypeLines = "application/x-ndjson"
	contentTypePcap  = "application/vnd.tcpdump.pcap"
)

// revokeInterval is how often the rights of open streams are checked.
const revokeInterval = 5 * time.Second

// stream is an answer without known end. It is sent while it is produced.
type stream struct {
	contentType string
	run         func(ctx context.Context, w io.Writer) error
	// end, if set, is called in any case, even if run is not.
	end func()
}

// lines is a stream of JSON values, one on each line. An error after the first
// one is sent as the last line.
func lines(run func(ctx context.Context, emit func(any) error) error) stream {
	return stream{contentType: contentTypeLines, run: func(ctx context.Context, w io.Writer) error {
		e := json.NewEncoder(w)
		err := run(ctx, func(v any) error { return e.Encode(v) })
		if err != nil && ctx.Err() == nil {
			_ = e.Encode(Error{err.Error()}) // the client may be gone
		}
		return nil
	}}
}

// flusher sends everything at once.
type flusher struct {
	http.ResponseWriter
	c *http.ResponseController
}

// writeTime is how long a client may take for a part of a stream. It must not
// keep its place by not reading.
const writeTime = 30 * time.Second

func (f flusher) Write(b []byte) (int, error) {
	_ = f.c.SetWriteDeadline(time.Now().Add(writeTime)) // keep the default if unsupported
	n, err := f.ResponseWriter.Write(b)
	return n, errors.Join(err, f.c.Flush())
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request, v stream) {
	if v.end != nil {
		defer v.end()
	}
	user := identity(r).User
	if !s.streams.take(user) {
		reply(w, http.StatusServiceUnavailable, Error{"too many streams are open"})
		return
	}
	defer s.streams.give(user)
	c := http.NewResponseController(w)
	_ = errors.Join(c.SetWriteDeadline(time.Time{}), c.SetReadDeadline(time.Time{})) // keep the default if unsupported
	w.Header().Set("Content-Type", v.contentType)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	supervise.Go("api", func() {
		s.revoke(ctx, r, func() {
			cancel()
			_ = c.SetWriteDeadline(time.Now()) // it may be waiting for the client
		})
	})
	if err := v.run(ctx, flusher{w, c}); err != nil && ctx.Err() == nil {
		s.Log.Warn("stream ended", "path", r.URL.Path, "error", err)
	}
	if ctx.Err() == nil {
		_ = c.SetWriteDeadline(time.Now().Add(writeTime)) // for the end
	}
}

// revoke ends a stream when its user loses the right to it.
func (s *Server) revoke(ctx context.Context, r *http.Request, cancel func()) {
	class := identity(r).Class
	gone := s.Auth.Gone(bearer(r))
	t := time.NewTicker(cmp.Or(s.RevokeInterval, revokeInterval))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-gone:
			cancel()
			return
		case <-t.C:
			if id, err := s.authenticate(r); err != nil || id.Class < class {
				cancel()
				return
			}
		}
	}
}

func (s *Server) logs(_ http.ResponseWriter, r *http.Request) (any, error) {
	q := r.URL.Query()
	f, limit := logs.All, defaultLogs
	f.Sources = q["source"]
	if l := q.Get("level"); l != "" {
		if err := f.Level.UnmarshalText([]byte(l)); err != nil {
			return nil, badRequest(err)
		}
	}
	if m := q.Get("match"); m != "" {
		var err error
		if f.Match, err = logs.Pattern(m); err != nil {
			return nil, badRequest(err)
		}
	}
	if v := q.Get("since"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			f.Since = time.Now().Add(-d)
		} else if f.Since, err = time.Parse(time.RFC3339, v); err != nil {
			return nil, badRequest(fmt.Errorf("since: %q is neither a duration like 10m nor a time", v))
		}
	}
	if l := q.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 0 || n > maxLogs {
			return nil, badRequest(fmt.Errorf("limit must be from 0 to %d", maxLogs))
		}
		limit = n
	}
	var last []logs.Entry
	pos := uint64(0)
	if limit > 0 {
		last, pos = s.Logs.Last(r.Context(), f, limit)
	} else {
		_, pos = s.Logs.Last(r.Context(), logs.All, 1)
	}
	if q.Get("follow") == "" {
		return append([]logs.Entry{}, last...), nil
	}
	return lines(func(ctx context.Context, emit func(any) error) error {
		for {
			for _, e := range last {
				if err := emit(e); err != nil {
					return err
				}
			}
			var err error
			if last, pos, _, err = s.Logs.Next(ctx, f, pos, defaultLogs); err != nil {
				return err
			}
		}
	}), nil
}

// ProbeRequest asks for ping, traceroute or both in one, see package probe.
type ProbeRequest struct {
	Target     string `json:"target"` // name or address
	Family     string `json:"family,omitempty"`
	Source     string `json:"source,omitempty"`
	Instance   string `json:"instance,omitempty"`
	Hops       int    `json:"hops,omitempty"`
	Count      int    `json:"count,omitempty"`
	IntervalMS int    `json:"interval_ms,omitempty"`
	TimeoutMS  int    `json:"timeout_ms,omitempty"`
	Size       int    `json:"size,omitempty"`
	DF         bool   `json:"do_not_fragment,omitempty"`
	// PathMTU searches the largest packet that gets through, instead of sending
	// probes of one size.
	PathMTU bool `json:"path_mtu,omitempty"`
	// Paths tests so many flows, each with its own source port. Results with a hop
	// belong to the search for the way, the others are packets to the destination.
	Paths int `json:"paths,omitempty"`
	// Port is the TCP port to test paths with, 443 by default.
	Port int `json:"port,omitempty"`
}

// ProbeEvent is a line of the answer. One of the fields is set.
type ProbeEvent struct {
	Target  *netip.Addr    `json:"target,omitempty"`
	Host    *Host          `json:"host,omitempty"`
	Result  *probe.Result  `json:"result,omitempty"`
	PathMTU *probe.PathMTU `json:"path_mtu,omitempty"` // at the end of a search
}

// Host is what is known about an address on the path.
type Host struct {
	Address netip.Addr `json:"address"`
	Name    string     `json:"name,omitempty"`
	AS      string     `json:"as,omitempty"` // origin of the route to it
}

func (s *Server) probe(w http.ResponseWriter, r *http.Request) (any, error) {
	req, err := body[ProbeRequest](w, r)
	if err != nil {
		return nil, err
	}
	if req.PathMTU && (req.Hops != 0 || req.Count != 0 || req.Size != 0 || req.IntervalMS != 0) {
		return nil, badRequest(errors.New("path_mtu cannot be combined with hops, count, size or interval_ms"))
	}
	if req.Paths != 0 && (req.PathMTU || req.DF || req.Size != 0 || req.TimeoutMS != 0) {
		return nil, badRequest(errors.New("paths cannot be combined with path_mtu, size, do_not_fragment or timeout_ms"))
	}
	target, err := s.resolve(r.Context(), req)
	if err != nil {
		return nil, badRequest(err)
	}
	o := probe.Options{
		Paths: req.Paths, Port: req.Port,
		Target: target, Device: vrf.Device(req.Instance), Hops: req.Hops, Count: req.Count, Size: req.Size, DF: req.DF,
		Interval: time.Duration(req.IntervalMS) * time.Millisecond, Timeout: time.Duration(req.TimeoutMS) * time.Millisecond,
	}
	if req.Source != "" {
		if o.Source, err = netip.ParseAddr(req.Source); err != nil {
			return nil, badRequest(err)
		}
	}
	if err := errors.Join(o.Validate(), s.instance(req.Instance)); err != nil {
		return nil, badRequest(err)
	}
	return lines(func(ctx context.Context, emit func(any) error) error {
		if err := emit(ProbeEvent{Target: &target}); err != nil {
			return err
		}
		if !req.PathMTU {
			return s.named(ctx, req.Instance, emit, func(ctx context.Context, emit func(probe.Result) error) error { return s.Probe(ctx, o, emit) })
		}
		var found probe.PathMTU
		err := s.named(ctx, req.Instance, emit, func(ctx context.Context, emit func(probe.Result) error) (err error) {
			found, err = s.SearchMTU(ctx, o, emit)
			return err
		})
		if err != nil {
			return err
		}
		return emit(ProbeEvent{PathMTU: &found})
	}), nil
}

// named runs a probe and adds names and AS numbers to the results, without delaying them.
func (s *Server) named(ctx context.Context, instance string, emit func(any) error, run func(context.Context, func(probe.Result) error) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results, hosts := make(chan probe.Result), make(chan Host, 256)
	end := supervise.Result("probe", func() error {
		return run(ctx, func(r probe.Result) error {
			select {
			case results <- r:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	})
	seen, waiting := map[netip.Addr]bool{}, 0
	var ended error
	for done := false; !done || waiting > 0; {
		var err error
		select {
		case r := <-results:
			if r.From.IsValid() && !seen[r.From] && len(seen) < cap(hosts) {
				seen[r.From] = true
				waiting++
				supervise.Go("probe", func() {
					h := Host{Address: r.From}
					defer func() { hosts <- h }() // somebody waits for it
					h = s.describe(ctx, r.From, instance)
				})
			}
			err = emit(ProbeEvent{Result: &r})
		case h := <-hosts:
			waiting--
			// Also if nothing is known, so that nobody waits for it.
			err = emit(ProbeEvent{Host: &h})
		case ended = <-end:
			done = true
		}
		if err != nil {
			return err
		}
	}
	return ended
}

// SpeedTestRequest starts a measurement. Everything but the target is optional.
type SpeedTestRequest struct {
	Target        string `json:"target"` // name or address
	Family        string `json:"family,omitempty"`
	Port          int    `json:"port,omitempty"`
	Source        string `json:"source,omitempty"`
	Instance      string `json:"instance,omitempty"`
	Reverse       bool   `json:"reverse,omitempty"`
	Bidirectional bool   `json:"bidirectional,omitempty"`
	Duration      int    `json:"duration,omitempty"` // in seconds
	Streams       int    `json:"streams,omitempty"`
	UDP           bool   `json:"udp,omitempty"`
	Bitrate       uint64 `json:"bitrate,omitempty"` // in bits per second
}

// SpeedTestEvent is a line of the answer. One of the fields is set.
type SpeedTestEvent struct {
	Options *speedtest.Options `json:"options,omitempty"` // with the defaults
	Result  *speedtest.Result  `json:"result,omitempty"`
}

func (s *Server) speedTest(w http.ResponseWriter, r *http.Request) (any, error) {
	req, err := body[SpeedTestRequest](w, r)
	if err != nil {
		return nil, err
	}
	target, err := s.resolve(r.Context(), ProbeRequest{Target: req.Target, Family: req.Family})
	if err != nil {
		return nil, badRequest(err)
	}
	o := speedtest.Options{
		Target: target, Port: req.Port, Instance: req.Instance, Reverse: req.Reverse, Both: req.Bidirectional,
		Duration: req.Duration, Streams: req.Streams, UDP: req.UDP, Bitrate: req.Bitrate,
	}
	if req.Source != "" {
		if o.Source, err = netip.ParseAddr(req.Source); err != nil {
			return nil, badRequest(err)
		}
	}
	if err := errors.Join(o.Validate(), s.instance(req.Instance)); err != nil {
		return nil, badRequest(err)
	}
	return lines(func(ctx context.Context, emit func(any) error) error {
		if err := emit(SpeedTestEvent{Options: &o}); err != nil {
			return err
		}
		return s.Platform.SpeedTest(ctx, o, func(r speedtest.Result) error { return emit(SpeedTestEvent{Result: &r}) })
	}), nil
}

func (s *Server) resolve(ctx context.Context, req ProbeRequest) (netip.Addr, error) {
	if a, err := netip.ParseAddr(req.Target); err == nil {
		return a, nil
	}
	network, ok := map[string]string{"": "ip", "inet": "ip4", "inet6": "ip6"}[req.Family]
	if !ok {
		return netip.Addr{}, fmt.Errorf("unknown family %q", req.Family)
	}
	ctx, cancel := context.WithTimeout(ctx, resolveTime)
	defer cancel()
	l, err := s.Resolver.LookupNetIP(ctx, network, req.Target)
	if err != nil {
		return netip.Addr{}, err
	}
	return l[0].Unmap(), nil
}

func (s *Server) describe(ctx context.Context, a netip.Addr, instance string) Host {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	h := Host{Address: a}
	// Both are nice to have. BIRD comes first, because a DNS server that does
	// not answer uses up the time.
	if page, err := s.Routing.Routes(ctx, bird.RouteQuery{For: a.WithZone("").String(), Instance: instance, Limit: 1, Brief: true}); err == nil && len(page.Routes) > 0 {
		if path := strings.Fields(page.Routes[0].ASPath); len(path) > 0 && !strings.HasSuffix(path[len(path)-1], bird.Cut) {
			h.AS = path[len(path)-1]
		}
	}
	if names, err := s.Resolver.LookupAddr(ctx, a.String()); err == nil && len(names) > 0 {
		h.Name = strings.TrimSuffix(names[0], ".")
	}
	return h
}

// stations adds what BIRD still keeps for the stations to what the relay knows.
func (s *Server) stations(ctx context.Context) []relay.Status {
	out := s.BMP.Status()
	if len(out) == 0 {
		return out
	}
	l, err := s.Routing.Connections(ctx)
	if err != nil {
		s.Log.Debug("the amount of data that waits for BMP stations is not complete", "error", err)
	}
	for _, c := range l {
		if i := slices.IndexFunc(out, func(x relay.Status) bool { return c.Kind == bird.BMP && x.Name == c.Name }); i >= 0 {
			out[i].Queued += c.Pending
		}
	}
	return out
}

// instance checks that a routing instance exists.
func (s *Server) instance(name string) error {
	if name != "" && s.Engine.Running().Entry("routing-instances", name) == nil {
		return fmt.Errorf("there is no routing instance %q", name)
	}
	return nil
}

// MaxMaintenance is a year, in minutes.
const MaxMaintenance = 365 * 24 * 60

// How long a restart waits for traffic to go, and for routes to return, in minutes.
const (
	DefaultDrain = 10
	MaxDrain     = 24 * 60
)

// CaptureOptions select the packets to show.
type CaptureOptions struct {
	Interface string
	Filter    string // in the language of tcpdump
	Count     int    // 0 for no limit
	Pcap      bool   // for other programs, instead of text
	Verbose   bool
}

func (s *Server) capture(_ http.ResponseWriter, r *http.Request) (any, error) {
	q := r.URL.Query()
	o := CaptureOptions{Interface: q.Get("interface"), Filter: q.Get("filter"), Pcap: q.Get("format") == "pcap", Verbose: q.Get("verbose") != ""}
	if c := q.Get("count"); c != "" {
		var err error
		if o.Count, err = strconv.Atoi(c); err != nil || o.Count < 0 {
			return nil, badRequest(fmt.Errorf("count: %q is not a number", c))
		}
	}
	links, err := s.Status.Links()
	if err != nil {
		return nil, err
	}
	for _, l := range links {
		if l.Name == o.Interface {
			kind := contentTypePlain
			if o.Pcap {
				kind = contentTypePcap
			}
			return stream{contentType: kind, run: func(ctx context.Context, w io.Writer) error { return s.Platform.Capture(ctx, o, w) }}, nil
		}
	}
	return nil, badRequest(fmt.Errorf("there is no interface %q", o.Interface))
}

// visible removes the devices of routing instances, which are not interfaces
// that a user configures.
func visible(links []netif.Link) []netif.Link {
	out := links[:0]
	for _, l := range links {
		if l.Kind != netif.VRF {
			out = append(out, l)
		}
	}
	return out
}

func (s *Server) moreRoutes(mux *http.ServeMux) {
	s.route(mux, "GET /v1/logs", auth.ReadOnly, s.logs)
	s.route(mux, "POST /v1/probe", auth.Operator, s.probe)
	s.route(mux, "POST /v1/speed-test", auth.Operator, s.speedTest)
	s.route(mux, "GET /v1/capture", auth.Operator, s.capture)
	s.route(mux, "GET /v1/neighbors", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.Status.Neighbors() })
	s.route(mux, "GET /v1/mac-addresses", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		q := r.URL.Query()
		l, err := s.Status.MACs()
		return slices.DeleteFunc(l, func(m netif.LearnedMAC) bool {
			name, mac := q.Get("interface"), q.Get("mac")
			return name != "" && name != m.Interface && name != m.Bridge || mac != "" && !strings.EqualFold(mac, m.MAC)
		}), err
	})
	s.route(mux, "GET /v1/offloads", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return s.Status.Offloading(r.URL.Query().Get("interface"))
	})
	s.route(mux, "GET /v1/pluggables", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return s.Status.Pluggables(r.URL.Query().Get("interface"), true)
	})
	s.route(mux, "GET /v1/dhcp/relay", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.DHCPRelay.Status(), nil })
	s.route(mux, "GET /v1/dhcp", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.DHCP.Leases(), nil })
	s.route(mux, "GET /v1/system/certificates", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.Certificates.Status(), nil })
	s.route(mux, "GET /v1/system/certificate-authorities", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.Authorities(), nil })
	s.route(mux, "POST /v1/system/certificates/{name}/renew", auth.Operator, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		err := s.Certificates.Renew(r.PathValue("name"))
		if errors.Is(err, certs.ErrUnknown) || errors.Is(err, certs.ErrNotIssued) {
			err = badRequest(err)
		}
		return nil, err
	})
	s.route(mux, "GET /v1/system/packages", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.Platform.Packages() })
	s.route(mux, "POST /v1/system/clock", auth.SuperUser, func(w http.ResponseWriter, r *http.Request) (any, error) {
		req, err := body[ClockRequest](w, r)
		if err != nil {
			return nil, err
		}
		t, err := clock.Parse(req.Time)
		if err != nil {
			return nil, badRequest(err)
		}
		if err := s.Clock.Set(t); err != nil {
			return nil, err
		}
		return s.Clock.Status(), nil
	})
	s.route(mux, "GET /v1/system/guest-agent", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.Guest.Status(), nil })
	s.route(mux, "GET /v1/system/clock", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.Clock.Status(), nil })
	s.route(mux, "GET /v1/system/cpu", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.CPU.Usage(), nil })
	s.route(mux, "GET /v1/system/processes", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return s.CPU.Processes(r.Context())
	})
	s.route(mux, "GET /v1/system/memory", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.Memory.Status(), nil })
	s.route(mux, "POST /v1/system/memory/resume", auth.Operator, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		if err := s.Memory.Resume(r.Context()); err != nil {
			return nil, badRequest(err)
		}
		return nil, nil
	})
	s.route(mux, "GET /v1/maintenance", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return s.Maintenance.Status(r.Context())
	})
	for name, f := range map[string]func(context.Context, MaintenanceRequest) error{
		"start": func(ctx context.Context, q MaintenanceRequest) error {
			if q.Minutes < 0 || q.Minutes > MaxMaintenance {
				return badRequest(fmt.Errorf("minutes must be from 0 to %d", MaxMaintenance))
			}
			return s.Maintenance.Start(ctx, q.Target, q.Text, time.Duration(q.Minutes)*time.Minute)
		},
		// Not an option of /v1/system/reboot: a router without it would restart at once.
		"restart": func(ctx context.Context, q MaintenanceRequest) error {
			if q.Target != (maintenance.Target{}) {
				return badRequest(errors.New("only the whole router can restart"))
			}
			if q.Minutes < 0 || q.Minutes > MaxDrain {
				return badRequest(fmt.Errorf("minutes must be from 0 to %d", MaxDrain))
			}
			return s.Maintenance.Restart(ctx, q.Text, time.Duration(cmp.Or(q.Minutes, DefaultDrain))*time.Minute)
		},
		"close-sessions": func(ctx context.Context, q MaintenanceRequest) error {
			return s.Maintenance.CloseSessions(ctx, q.Target)
		},
		"stop": func(ctx context.Context, q MaintenanceRequest) error { return s.Maintenance.Stop(ctx, q.Target) },
	} {
		s.route(mux, "POST /v1/maintenance/"+name, auth.Operator, func(w http.ResponseWriter, r *http.Request) (any, error) {
			req, err := body[MaintenanceRequest](w, r)
			if err != nil {
				return nil, err
			}
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(maintenanceTimeout)) // keep the default if unsupported
			err = f(r.Context(), req)
			if errors.Is(err, maintenance.ErrRequest) {
				err = badRequest(err)
			}
			return nil, err
		})
	}
	s.route(mux, "GET /v1/system/lockouts", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) {
		l, _ := s.Auth.Sources()
		return l, nil
	})
	s.route(mux, "POST /v1/system/lockouts/clear", auth.Operator, func(w http.ResponseWriter, r *http.Request) (any, error) {
		req, err := body[ClearLockoutRequest](w, r)
		if err != nil {
			return nil, err
		}
		found, err := s.Auth.Forgive(req.Source)
		if err == nil && !found && req.Source != "" {
			err = fmt.Errorf("there were no failed logins from %s", req.Source)
		}
		if err != nil {
			return nil, badRequest(err)
		}
		return nil, nil
	})
	s.route(mux, "GET /v1/system/backup", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.Backups.Status(), nil })
	s.route(mux, "POST /v1/system/backup/{name}/push", auth.SuperUser, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		err := s.Backups.Push(r.PathValue("name"), r.URL.Query().Get("adopt") == "true")
		if errors.Is(err, backup.ErrUnknown) {
			err = badRequest(err)
		}
		return nil, err
	})
	s.route(mux, "GET /v1/system/dynamic-dns", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.DynamicDNS.Status(), nil })
	s.route(mux, "POST /v1/system/dynamic-dns/{name}/update", auth.SuperUser, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		err := s.DynamicDNS.Update(r.PathValue("name"), r.URL.Query().Get("adopt") == "true")
		if errors.Is(err, dyndns.ErrUnknown) {
			err = badRequest(err)
		}
		return nil, err
	})
	s.route(mux, "GET /v1/services", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.Health.Services() })
	s.route(mux, "POST /v1/services/{name}/restart", auth.Operator, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return nil, s.Health.Restart(r.PathValue("name"))
	})
	s.dnsRoutes(mux)
	s.route(mux, "GET /v1/lldp/neighbors", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.LLDP.Neighbors(), nil })
	s.route(mux, "GET /v1/vrrp", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.VRRP.Status(), nil })
	s.route(mux, "GET /v1/speed-test", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.SpeedServer.Status(), nil })
	s.route(mux, "GET /v1/sflow", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.SFlow.Status(), nil })
	s.route(mux, "GET /v1/routes/checks", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.Gateways.Status(), nil })
	s.route(mux, "GET /v1/routes/summary", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return s.Routing.Summary(r.Context())
	})
	s.route(mux, "GET /v1/routes/connections", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return s.Routing.Connections(r.Context())
	})
	s.route(mux, "GET /v1/router-advertisements", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return s.Routing.Advertisements(r.Context())
	})
	s.route(mux, "POST /v1/bgp/clear", auth.Operator, func(w http.ResponseWriter, r *http.Request) (any, error) {
		req, err := body[ClearRequest](w, r)
		if err != nil {
			return nil, err
		}
		if err := s.instance(req.Instance); err != nil {
			return nil, badRequest(err)
		}
		err = s.Routing.Clear(r.Context(), req.Instance, req.Neighbor, req.Soft)
		if errors.Is(err, bird.ErrQuery) {
			err = badRequest(err)
		}
		return nil, err
	})
	s.route(mux, "POST /v1/neighbors/clear", auth.Operator, func(w http.ResponseWriter, r *http.Request) (any, error) {
		req, err := body[netif.NeighborQuery](w, r)
		if err != nil {
			return nil, err
		}
		if err := s.instance(req.Instance); err != nil {
			return nil, badRequest(err)
		}
		n, err := s.Status.ClearNeighbors(req)
		var nothing netif.NeighborError
		switch {
		case errors.As(err, &nothing) && nothing.Missing:
			return nil, failure{http.StatusNotFound, err}
		case errors.As(err, &nothing):
			return nil, badRequest(err)
		case err != nil:
			return nil, err
		}
		return ClearNeighborsResult{n}, nil
	})
	s.route(mux, "POST /v1/rpki/clear", auth.Operator, func(w http.ResponseWriter, r *http.Request) (any, error) {
		req, err := body[ClearCacheRequest](w, r)
		if err != nil {
			return nil, err
		}
		err = s.Routing.ClearCache(r.Context(), req.Server)
		if errors.Is(err, bird.ErrQuery) {
			err = badRequest(err)
		}
		return nil, err
	})
	s.route(mux, "GET /v1/bmp/stations", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return s.stations(r.Context()), nil
	})
	s.route(mux, "POST /v1/bmp/clear", auth.Operator, func(w http.ResponseWriter, r *http.Request) (any, error) {
		req, err := body[ClearStationRequest](w, r)
		if err == nil {
			err = s.BMP.Clear(req.Station)
		}
		if errors.Is(err, relay.ErrUnknown) || errors.Is(err, relay.ErrUnresolved) {
			err = badRequest(err)
		}
		return nil, err
	})
	s.route(mux, "GET /v1/nat/rules", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) { return s.NAT.Rules(r.Context()) })
	s.route(mux, "GET /v1/nat/translations", auth.ReadOnly, s.translations)
	s.route(mux, "GET /v1/nat64", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) { return s.NAT64.State(r.Context()) })
	s.route(mux, "GET /v1/nat64/clients", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) { return s.NAT64.Clients() })
	s.route(mux, "GET /v1/firewall/rules", auth.SuperUser, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		out, err := s.Firewall.Rules(r.Context())
		return text{contentTypePlain, out}, err
	})
	s.route(mux, "GET /v1/metrics", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return stream{contentType: contentTypePlain, run: func(ctx context.Context, w io.Writer) error { return s.Collect(ctx).WriteText(w) }}, nil
	})
	s.route(mux, "POST /v1/system/software/fetch", auth.SuperUser, func(w http.ResponseWriter, r *http.Request) (any, error) {
		req, err := body[FetchRequest](w, r)
		if err != nil {
			return nil, err
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(uploadTimeout)) // keep the default if unsupported
		return s.Platform.Fetch(r.Context(), req.URL, req.UpgradeOptions)
	})
}

const metricsAge = time.Second

// MetricsHandler serves metrics without login, for a listener of its own.
func (s *Server) MetricsHandler() http.Handler {
	mux := http.NewServeMux()
	// Anybody may ask, so many who do at the same time share an answer.
	var mu sync.Mutex
	var last []byte
	var at time.Time
	collect := func(ctx context.Context) []byte {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(at) > metricsAge {
			var b bytes.Buffer
			_ = s.Collect(context.WithoutCancel(ctx)).WriteText(&b) // a buffer takes everything
			last, at = b.Bytes(), time.Now()
		}
		return last
	}
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentTypePlain)
		_, _ = w.Write(collect(r.Context())) // the client is gone if this fails
	})
	return mux
}
