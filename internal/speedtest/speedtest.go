// Package speedtest measures the throughput to another machine with iperf3.
package speedtest

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"time"

	"github.com/routedbits/axion/internal/vrf"
)

// Limits and defaults. A test takes bandwidth and processor time from real traffic.
const (
	DefaultPort     = 5201
	DefaultDuration = 10
	MaxDuration     = 60 // seconds
	MaxStreams      = 8  // each has a buffer of 128 KiB in /tmp, or two
	MinBitrate      = 64_000
	MaxBitrate      = 1_000_000_000_000
	// Patience is how long a test may take beyond its duration, to connect and to
	// exchange results.
	Patience = 15 * time.Second
	// The results of a second take less than 1 KiB for each stream.
	maxLine = 64 << 10
)

// Failure is a line that makes Read fail, like those of iperf3.
func Failure(text string) []byte {
	b, _ := json.Marshal(map[string]string{"event": "error", "data": text}) // always possible
	return append(b, '\n')
}

// ErrBusy is returned while another test runs: they would measure each other.
var ErrBusy = errors.New("another speed test is running")

// Options say what to measure.
type Options struct {
	Target   netip.Addr `json:"target"`
	Port     int        `json:"port,omitempty"`
	Source   netip.Addr `json:"source,omitzero"`
	Instance string     `json:"instance,omitempty"`
	// Reverse makes the other side send, Both makes both sides send at the same time.
	Reverse  bool `json:"reverse,omitempty"`
	Both     bool `json:"bidirectional,omitempty"`
	Duration int  `json:"duration,omitempty"` // in seconds
	Streams  int  `json:"streams,omitempty"`
	UDP      bool `json:"udp,omitempty"`
	// Bitrate is a limit in bits per second for all streams of a direction together.
	// Zero is as fast as possible.
	Bitrate uint64 `json:"bitrate,omitempty"`
}

// Validate checks the options and fills in defaults.
func (o *Options) Validate() error {
	o.Port = cmp.Or(o.Port, DefaultPort)
	o.Duration = cmp.Or(o.Duration, DefaultDuration)
	o.Streams = cmp.Or(o.Streams, 1)
	if o.Instance != "" {
		if _, err := vrf.NameType.Parse(o.Instance); err != nil {
			return err
		}
	}
	switch {
	case !o.Target.IsValid() || o.Target.IsUnspecified() || o.Target.IsMulticast():
		return fmt.Errorf("%s cannot be tested", o.Target)
	case o.Target.Zone() != "" || o.Target.IsLinkLocalUnicast() || o.Source.Zone() != "":
		return errors.New("link-local addresses cannot be tested")
	case o.Source.IsValid() && o.Source.Is4() != o.Target.Is4():
		return errors.New("source and target are of different address families")
	case o.Port < 1 || o.Port > 65535:
		return errors.New("the port must be from 1 to 65535")
	case o.Reverse && o.Both:
		return errors.New("a test is either in reverse or in both directions")
	case o.Duration < 1 || o.Duration > MaxDuration:
		return fmt.Errorf("the duration must be from 1 to %d seconds", MaxDuration)
	case o.Streams < 1 || o.Streams > MaxStreams:
		return fmt.Errorf("the number of streams must be from 1 to %d", MaxStreams)
	case o.UDP && o.Bitrate == 0:
		return errors.New("a test with UDP needs a bitrate")
	case o.Bitrate != 0 && (o.Bitrate < MinBitrate || o.Bitrate > MaxBitrate):
		return errors.New("the bitrate must be from 64k to 1000g")
	}
	return nil
}

// Args returns the arguments for iperf3. The options must be valid.
func (o Options) Args() []string {
	args := []string{
		"--client", o.Target.String(), "--port", strconv.Itoa(o.Port), "--time", strconv.Itoa(o.Duration),
		"--parallel", strconv.Itoa(o.Streams), "--connect-timeout", "5000", "--json-stream", "--forceflush",
	}
	if o.Source.IsValid() {
		args = append(args, "--bind", o.Source.String())
	}
	if o.Instance != "" {
		args = append(args, "--bind-dev", vrf.Device(o.Instance))
	}
	if o.Reverse {
		args = append(args, "--reverse")
	}
	if o.Both {
		args = append(args, "--bidir")
	}
	if o.UDP {
		args = append(args, "--udp")
	}
	if o.Bitrate > 0 {
		args = append(args, "--bitrate", strconv.FormatUint(o.Bitrate/uint64(o.Streams), 10))
	}
	return args
}

// Transfer is what went in one direction.
type Transfer struct {
	Bytes         int64   `json:"bytes"`
	BitsPerSecond float64 `json:"bits_per_second"`
	// Retransmits are only known for TCP, and only where this router sends or at the end.
	Retransmits *int64 `json:"retransmits,omitempty"`
	// The rest is only known for UDP, where this router receives or at the end.
	Packets  int64    `json:"packets,omitempty"`
	Lost     *int64   `json:"lost,omitempty"`
	JitterMS *float64 `json:"jitter_ms,omitempty"`
}

// Result is about a part of a test, or all of it.
type Result struct {
	Start    float64   `json:"start"` // in seconds
	End      float64   `json:"end"`
	Sent     *Transfer `json:"sent,omitempty"` // by this router
	Received *Transfer `json:"received,omitempty"`
	// Summary is set for the last one. What was sent is what has arrived there.
	Summary bool `json:"summary,omitempty"`
}

// sum is what iperf3 says about all streams of one direction.
type sum struct {
	Start         float64  `json:"start"`
	End           float64  `json:"end"`
	Bytes         int64    `json:"bytes"`
	BitsPerSecond float64  `json:"bits_per_second"`
	Retransmits   *int64   `json:"retransmits"`
	Packets       int64    `json:"packets"`
	Lost          *int64   `json:"lost_packets"`
	JitterMS      *float64 `json:"jitter_ms"`
}

func (s *sum) transfer() *Transfer {
	if s == nil {
		return nil
	}
	return &Transfer{s.Bytes, s.BitsPerSecond, s.Retransmits, s.Packets, s.Lost, s.JitterMS}
}

// event is a line of iperf3.
type event struct {
	Event string          `json:"event"`
	Data  json.RawMessage `json:"data"`
}

func scanner(r io.Reader) *bufio.Scanner {
	in := bufio.NewScanner(r)
	in.Buffer(make([]byte, 0, 4<<10), maxLine)
	return in
}

// parse reads a line. An empty one is no event.
func parse(line []byte) (e event, err error) {
	if len(bytes.TrimSpace(line)) == 0 {
		return e, nil
	}
	if err := json.Unmarshal(line, &e); err != nil {
		return e, fmt.Errorf("iperf3: %w", err)
	}
	return e, nil
}

// Read reports the results in the output of iperf3 for these options. Much of it comes
// from the other side, which can be anybody.
func Read(r io.Reader, o Options, emit func(Result) error) error {
	in := scanner(r)
	done := false
	for in.Scan() {
		e, err := parse(in.Bytes())
		if err != nil {
			return err
		}
		var out *Result
		switch e.Event {
		case "error":
			var text string
			if err := json.Unmarshal(e.Data, &text); err != nil {
				return fmt.Errorf("iperf3: %w", err)
			}
			return errors.New(text)
		case "interval":
			out, err = interval(e.Data, o)
		case "end":
			out, err = summary(e.Data, o)
			done = out != nil
		}
		if err != nil {
			return fmt.Errorf("iperf3: %w", err)
		}
		if out != nil {
			if err := emit(*out); err != nil {
				return err
			}
		}
	}
	if err := in.Err(); err != nil {
		return err
	}
	if !done {
		return errors.New("the test ended without a result")
	}
	return nil
}

func interval(b []byte, o Options) (*Result, error) {
	var v struct {
		Sum  *sum `json:"sum"`
		Back *sum `json:"sum_bidir_reverse"`
	}
	if err := json.Unmarshal(b, &v); err != nil || v.Sum == nil {
		return nil, err
	}
	return directions(o, v.Sum, v.Back), nil
}

func summary(b []byte, o Options) (*Result, error) {
	var v struct {
		Sent         *sum `json:"sum_sent"`
		Received     *sum `json:"sum_received"`
		BackSent     *sum `json:"sum_sent_bidir_reverse"`
		BackReceived *sum `json:"sum_received_bidir_reverse"`
	}
	if err := json.Unmarshal(b, &v); err != nil || v.Received == nil {
		return nil, err
	}
	// Only the sender knows what it had to send again.
	for _, x := range [][2]*sum{{v.Sent, v.Received}, {v.BackSent, v.BackReceived}} {
		if x[0] != nil && x[1] != nil {
			x[1].Retransmits = x[0].Retransmits
		}
	}
	out := directions(o, v.Received, v.BackReceived)
	out.Summary = true
	return out, nil
}

// directions tells what this router has sent from what it has received.
func directions(o Options, there, back *sum) *Result {
	out := &Result{Start: there.Start, End: there.End, Sent: there.transfer(), Received: back.transfer()}
	if o.Reverse {
		out.Sent, out.Received = nil, there.transfer()
	}
	return out
}
