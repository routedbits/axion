package speedtest

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/supervise"
	"github.com/routedbits/axion/internal/vrf"
)

// ServerOptions say how others may measure against this router. Who may is up to the
// firewall.
type ServerOptions struct {
	Port        int    `json:"port"`
	Instance    string `json:"instance,omitempty"`
	MaxDuration int    `json:"max_duration"` // in seconds
	// Bitrate ends tests that are faster, in bits per second. Zero is no limit.
	Bitrate uint64 `json:"bitrate_limit,omitempty"`
}

// Ports of a server. It may not use those below, and the router uses those above for its
// own connections.
const (
	LowestPort  = 1024
	HighestPort = 32767
	// LongestDuration is the largest limit for tests of others.
	LongestDuration = 3600
)

// Validate checks the options and fills in defaults.
func (o *ServerOptions) Validate() error {
	o.Port = cmp.Or(o.Port, DefaultPort)
	o.MaxDuration = cmp.Or(o.MaxDuration, MaxDuration)
	if o.Instance != "" {
		if _, err := vrf.NameType.Parse(o.Instance); err != nil {
			return err
		}
	}
	switch {
	case o.Port < LowestPort || o.Port > HighestPort:
		return fmt.Errorf("the port must be from %d to %d", LowestPort, HighestPort)
	case o.MaxDuration < 1 || o.MaxDuration > LongestDuration:
		return fmt.Errorf("the duration must be from 1 to %d seconds", LongestDuration)
	case o.Bitrate != 0 && (o.Bitrate < MinBitrate || o.Bitrate > MaxBitrate):
		return errors.New("the bitrate must be from 64k to 1000g")
	}
	return nil
}

// Args returns the arguments for iperf3. The options must be valid.
func (o ServerOptions) Args() []string {
	args := []string{
		"--server", "--port", strconv.Itoa(o.Port), "--json-stream", "--forceflush",
		"--server-max-duration", strconv.Itoa(o.MaxDuration),
		// Somebody who connects and then does nothing must not keep others away.
		"--idle-timeout", "10", "--rcv-timeout", "10000",
	}
	if o.Bitrate > 0 {
		args = append(args, "--server-bitrate-limit", strconv.FormatUint(o.Bitrate, 10))
	}
	if o.Instance != "" {
		args = append(args, "--bind-dev", vrf.Device(o.Instance))
	}
	return args
}

// Served is a test that somebody has made against this router.
type Served struct {
	At       time.Time  `json:"at"`
	From     netip.Addr `json:"from,omitzero"`
	UDP      bool       `json:"udp,omitempty"`
	Duration float64    `json:"duration"` // in seconds
	// Bits per second, as far as this side knows.
	Sent     float64 `json:"sent_bits_per_second,omitempty"`
	Received float64 `json:"received_bits_per_second,omitempty"`
	Error    string  `json:"error,omitempty"`

	sent, received int64
}

// ReadServer reports the tests in the output of an iperf3 server until it ends.
func ReadServer(r io.Reader, begun func(), emit func(Served)) error {
	in := scanner(r)
	var t *Served
	refused, failed := "", ""
	finish := func() {
		if t == nil && refused == "" {
			return
		}
		if t == nil {
			t = &Served{At: time.Now()}
		}
		t.Error = refused
		if t.Duration > 0 {
			t.Sent, t.Received = 8*float64(t.sent)/t.Duration, 8*float64(t.received)/t.Duration
		}
		emit(*t)
		t, refused = nil, ""
	}
	for in.Scan() {
		e, err := parse(in.Bytes())
		if err != nil {
			return err
		}
		switch e.Event {
		case "start":
			begun()
			if t, err = started(e.Data); err != nil {
				return fmt.Errorf("iperf3: %w", err)
			}
		case "interval":
			if t != nil {
				if err := t.add(e.Data); err != nil {
					return fmt.Errorf("iperf3: %w", err)
				}
			}
		case "error":
			if err := json.Unmarshal(e.Data, &refused); err != nil {
				return fmt.Errorf("iperf3: %w", err)
			}
			refused = strings.TrimPrefix(refused, "error - ")
			if strings.HasPrefix(refused, "unable to start listener") { // not about a test
				refused, failed = "", refused
			}
		case "end":
			finish()
		}
	}
	if err := in.Err(); err != nil {
		return err
	}
	if why := cmp.Or(refused, failed); why != "" {
		return errors.New(why)
	}
	return errors.New("the server has ended")
}

func started(b []byte) (*Served, error) {
	var v struct {
		Connected []struct {
			Remote string `json:"remote_host"`
		} `json:"connected"`
		Test struct {
			Protocol string `json:"protocol"`
		} `json:"test_start"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	t := &Served{At: time.Now(), UDP: v.Test.Protocol == "UDP"}
	if len(v.Connected) > 0 {
		a, _ := netip.ParseAddr(v.Connected[0].Remote) // unknown otherwise
		t.From = a.Unmap().WithZone("")
	}
	return t, nil
}

// add counts a second of a test. The sums at the end are not used: those of the other side
// are missing there.
func (t *Served) add(b []byte) error {
	type direction struct {
		sum
		Sender  bool `json:"sender"`
		Omitted bool `json:"omitted"` // a warm-up, after which the time begins again
	}
	var v struct {
		Sum  *direction `json:"sum"`
		Back *direction `json:"sum_bidir_reverse"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	before := t.Duration
	for _, d := range []*direction{v.Sum, v.Back} {
		// The last second comes twice if the other side gives up.
		if d == nil || d.Omitted || d.End <= before {
			continue
		}
		t.Duration = max(t.Duration, d.End)
		if d.Sender {
			t.sent += d.Bytes
		} else {
			t.received += d.Bytes
		}
	}
	return nil
}

// remembered is how many tests a server shows.
const remembered = 10

// ServerStatus is what is known about the server.
type ServerStatus struct {
	*ServerOptions
	Running bool     `json:"running"`
	Testing bool     `json:"testing"` // somebody does at the moment
	Error   string   `json:"error,omitempty"`
	Tests   []Served `json:"tests"` // the last ones, the newest first
}

// Server lets others measure against this router. Nothing runs without options.
type Server struct {
	// Start runs iperf3 until ctx ends, and writes what it says.
	Start func(ctx context.Context, o ServerOptions, w io.Writer) error
	Log   *slog.Logger

	mu      sync.Mutex
	options *ServerOptions
	stop    context.CancelFunc
	ended   chan struct{} // closed when the process that runs has ended
	status  ServerStatus
	changed chan struct{}
}

func (s *Server) signal() chan struct{} {
	if s.changed == nil {
		s.changed = make(chan struct{}, 1)
	}
	return s.changed
}

// Configure sets how the server works. There is none without options.
func (s *Server) Configure(o *ServerOptions) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if reflect.DeepEqual(o, s.options) {
		return
	}
	s.options, s.status = o, ServerStatus{}
	if s.stop != nil {
		s.stop()
	}
	select {
	case s.signal() <- struct{}{}:
	default: // one is waiting already
	}
}

// Hold stops the server and waits for its end, unless it has these options already.
func (s *Server) Hold(o *ServerOptions) {
	s.mu.Lock()
	same := reflect.DeepEqual(o, s.options)
	s.mu.Unlock()
	if same {
		return
	}
	s.Configure(nil)
	s.mu.Lock()
	ended := s.ended // no other one starts any more
	s.mu.Unlock()
	if ended == nil {
		return
	}
	select {
	case <-ended:
	case <-time.After(pause):
		s.Log.Error("the server for speed tests does not stop")
	}
}

// Status describes the server.
func (s *Server) Status() ServerStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.status
	out.ServerOptions, out.Tests = s.options, slices.Clone(out.Tests)
	if out.Tests == nil {
		out.Tests = []Served{}
	}
	return out
}

const pause = 5 * time.Second // after a failure

// Run keeps the server running until ctx ends.
func (s *Server) Run(ctx context.Context) {
	s.mu.Lock()
	changed := s.signal()
	s.mu.Unlock()
	last := ""
	for ctx.Err() == nil {
		s.mu.Lock()
		select {
		case <-changed: // these are the latest
		default:
		}
		o := s.options
		running, stop := context.WithCancel(ctx)
		s.stop = stop
		ended := make(chan struct{})
		if s.ended = nil; o != nil {
			s.ended = ended
		}
		s.mu.Unlock()
		var again <-chan time.Time
		if o != nil {
			err := s.serve(running, o)
			close(ended)
			if running.Err() == nil {
				if err.Error() != last {
					last = err.Error()
					s.Log.Error("the server for speed tests does not work", "error", err)
				}
				s.update(o, func(st *ServerStatus) { st.Running, st.Testing, st.Error = false, false, last })
				again = time.After(pause)
			} else {
				last = ""
			}
		}
		stop()
		select {
		case <-ctx.Done():
		case <-changed:
		case <-again:
		}
	}
}

// update changes the status, unless it is about other options by now.
func (s *Server) update(o *ServerOptions, f func(*ServerStatus)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.options == o {
		f(&s.status)
	}
}

// serve runs one process. It always returns an error.
func (s *Server) serve(ctx context.Context, o *ServerOptions) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r, w := io.Pipe()
	ended := supervise.Result("speed test", func() error {
		defer func() { _ = w.Close() }() // in any case, as somebody reads
		err := s.Start(ctx, *o, w)
		_ = w.CloseWithError(err) // never fails
		return err
	})
	s.update(o, func(st *ServerStatus) { st.Running, st.Error = true, "" })
	var logged time.Time
	err := ReadServer(r, func() { s.update(o, func(st *ServerStatus) { st.Testing = true }) }, func(t Served) {
		// Somebody who only connects, again and again, must not fill the log.
		if t.From.IsValid() && time.Since(logged) > time.Second {
			logged = time.Now()
			s.Log.Info("speed test", "from", t.From, "sent", uint64(t.Sent), "received", uint64(t.Received), "error", t.Error)
		}
		s.update(o, func(st *ServerStatus) {
			st.Testing = false
			st.Tests = append([]Served{t}, st.Tests[:min(len(st.Tests), remembered-1)]...)
		})
	})
	cancel()
	_ = r.Close() // never fails
	<-ended       // the port is free again
	return err
}
