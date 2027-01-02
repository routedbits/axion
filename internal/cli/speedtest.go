package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/speedtest"
)

var speedOptions = options{
	{name: "reverse", help: "The other side sends"},
	{name: "bidirectional", help: "Both sides send at the same time"},
	{name: "duration", value: "<seconds>", help: "How long to measure (default: 10)"},
	{name: "streams", value: "<count>", help: "Connections at the same time (default: 1)"},
	{name: "udp", help: "Send UDP, and count what is lost; needs a bitrate"},
	{name: "bitrate", value: "<bits per second>", help: "Largest rate, such as 500m (default: none)"},
	{name: "port", value: "<port>", help: "Port of the server (default: 5201)"},
	{name: "source", value: "<address>", help: "Address of this router to use"},
	{name: "family", value: "<family>", help: "Address family for names", choices: []string{"inet", "inet6"}},
	instanceOption,
}

func speedTest(s *Shell, ctx context.Context, args []string) error {
	v, target, err := speedOptions.parse(args, 1)
	if err != nil {
		return err
	}
	if len(target) != 1 {
		return errors.New("usage: request speed-test <host> [<option> [<value>]]")
	}
	r := api.SpeedTestRequest{
		Target: target[0], Family: v["family"], Source: v["source"], Instance: v["instance"],
		Reverse: v["reverse"] != "", Bidirectional: v["bidirectional"] != "", UDP: v["udp"] != "",
	}
	var errs [4]error
	r.Duration, errs[0] = number(v, "duration", speedtest.DefaultDuration, 1, speedtest.MaxDuration)
	r.Streams, errs[1] = number(v, "streams", 1, 1, speedtest.MaxStreams)
	r.Port, errs[2] = number(v, "port", speedtest.DefaultPort, 1, 65535)
	if b := v["bitrate"]; b != "" {
		r.Bitrate, errs[3] = schema.BitsPerSecond(b)
	}
	if err := errors.Join(errs[:]...); err != nil {
		return err
	}
	var all []speedtest.Result
	err = client.Stream(ctx, s.Client, "POST", "/v1/speed-test", nil, r, func(e api.SpeedTestEvent) error {
		switch {
		case s.json && e.Result != nil:
			all = append(all, *e.Result)
		case s.json:
		case e.Options != nil:
			s.speedHead(*e.Options)
		case e.Result != nil:
			s.speedLine(*e.Result, r)
		}
		return nil
	})
	if err != nil || !s.json {
		return err
	}
	return s.show(all, nil)
}

func showSpeedTest(s *Shell, ctx context.Context) error {
	st, err := client.Get[speedtest.ServerStatus](ctx, s.Client, "/v1/speed-test", nil)
	if err != nil {
		return err
	}
	return s.show(st, func() {
		if st.ServerOptions == nil {
			s.printf("The server for speed tests is not configured.\n")
			return
		}
		state := "waiting for tests"
		switch {
		case st.Error != "":
			state = "failed"
		case !st.Running:
			state = "starting"
		case st.Testing:
			state = "in a test"
		}
		s.printf("State:            %s\n", state)
		if st.Error != "" {
			s.paragraph("Error:            " + st.Error)
		}
		s.printf("Port:             %d\n", st.Port)
		if st.Instance != "" {
			s.printf("Routing instance: %s\n", st.Instance)
		}
		s.printf("Maximum duration: %d seconds\n", st.MaxDuration)
		if st.Bitrate > 0 {
			s.printf("Bitrate limit:    %s\n", si(float64(st.Bitrate), "b/s"))
		}
		for _, t := range st.Tests {
			s.servedTest(t)
		}
	})
}

func (s *Shell) servedTest(t speedtest.Served) {
	protocol, from := "TCP", "an unknown address"
	if t.UDP {
		protocol = "UDP"
	}
	if t.From.IsValid() {
		from = t.From.String()
	}
	s.printf("\n%s from %s\n", t.At.Local().Format(time.DateTime), from)
	if t.Duration > 0 {
		s.printf("  %s, %.0f seconds, received %s, sent %s\n", protocol, t.Duration, si(t.Received, "b/s"), si(t.Sent, "b/s"))
	}
	if t.Error != "" {
		s.paragraph("  Error: " + t.Error)
	}
}

const speedColumns = "%-7s %12s %12s  %s\n"

func (s *Shell) speedHead(o speedtest.Options) {
	protocol, last := "TCP", "Retransmits"
	if o.UDP {
		protocol, last = "UDP", "Lost"
	}
	s.printf("Testing %s port %d with %s for %d seconds\n", o.Target, o.Port, protocol, o.Duration)
	s.printf(speedColumns, "Seconds", "Sent", "Received", last)
}

// speedLine shows a second as soon as it is over, so the columns cannot fit the contents.
func (s *Shell) speedLine(r speedtest.Result, q api.SpeedTestRequest) {
	when := fmt.Sprintf("%.0f-%.0f", r.Start, r.End)
	if r.Summary {
		when = "Total"
	}
	rate := func(t *speedtest.Transfer) string {
		if t == nil {
			return "-"
		}
		return si(t.BitsPerSecond, "b/s")
	}
	s.printf(speedColumns, when, rate(r.Sent), rate(r.Received), losses(r, q.UDP))
}

// losses adds up both directions, as far as they are known.
func losses(r speedtest.Result, udp bool) string {
	var n, packets int64
	var jitter float64
	known := false
	for _, t := range []*speedtest.Transfer{r.Sent, r.Received} {
		if t == nil {
			continue
		}
		v := t.Retransmits
		if udp {
			v = t.Lost
		}
		if v == nil {
			continue
		}
		known = true
		n += *v
		packets += t.Packets
		if t.JitterMS != nil {
			jitter = max(jitter, *t.JitterMS)
		}
	}
	switch {
	case !known:
		return "-"
	case !udp:
		return fmt.Sprint(n)
	}
	percent := 0.0
	if packets > 0 {
		percent = 100 * float64(n) / float64(packets)
	}
	return fmt.Sprintf("%d of %d (%.2f%%), jitter %.2f ms", n, packets, percent, jitter)
}
