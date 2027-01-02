package telemetry

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang/snappy"

	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/metrics"
	"github.com/routedbits/axion/internal/testutil"
)

func init() { firstPause, batchDelay = 10*time.Millisecond, 10*time.Millisecond }

func exporter(t *testing.T) *Exporter {
	t.Helper()
	b := logs.NewBuffer(logs.DefaultSize)
	x := &Exporter{Buffer: b, Log: slog.New(logs.Handler(b, nil)), Collect: func(context.Context) *metrics.Set {
		s := &metrics.Set{}
		s.Add("axion_up", metrics.Gauge, "", 1)
		return s
	}}
	t.Cleanup(func() { x.Configure(Config{BufferSize: logs.DefaultSize}) })
	return x
}

func entry(level logs.Level, message string) logs.Entry {
	return logs.Entry{Time: time.Unix(1, 5000).UTC(), Level: level, Source: logs.Bird, Message: message}
}

func receive(t *testing.T, c <-chan string) string {
	t.Helper()
	select {
	case s := <-c:
		return s
	case <-time.After(10 * time.Second):
		t.Fatal("nothing arrived")
		return ""
	}
}

func TestSyslogUDP(t *testing.T) {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	x := exporter(t)
	x.Buffer.Append(entry(logs.Error, "from before"))
	x.Buffer.Append(entry(logs.Info, "unimportant"))
	x.Configure(Config{Hostname: "r1", BufferSize: logs.DefaultSize, Syslog: []Syslog{
		{Name: "a", Address: c.LocalAddr().String(), Transport: UDP, Selection: Selection{Level: logs.Warning}},
	}})
	x.Buffer.Append(entry(logs.Warning, "second"))
	for _, want := range []string{"<27>1 1970-01-01T00:00:01.000005Z r1 bird - - - from before", "<28>1 1970-01-01T00:00:01.000005Z r1 bird - - - second"} {
		b := make([]byte, 1000)
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, err := c.ReadFrom(b)
		if err != nil || string(b[:n]) != want {
			t.Errorf("got %q, %v, want %q", b[:n], err, want)
		}
	}
}

// TestSyslogTCPReconnects also checks that a changed configuration continues
// where the old one stopped.
func TestSyslogTCPReconnects(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	got := make(chan string, 100)
	go func() {
		for { // every connection is closed after one message
			c, err := l.Accept()
			if err != nil {
				return
			}
			r := bufio.NewReader(c)
			var n int
			if _, err := fmt.Fscanf(r, "%d ", &n); err == nil {
				b := make([]byte, n)
				_, _ = io.ReadFull(r, b)
				got <- string(b[strings.LastIndex(string(b), "- ")+2:])
			}
			_ = c.Close()
		}
	}()
	x := exporter(t)
	conf := Config{BufferSize: logs.DefaultSize, Syslog: []Syslog{{Name: "a", Address: l.Addr().String(), Transport: TCP, Selection: Selection{Level: logs.Debug, Sources: []string{logs.Bird}}}}}
	x.Configure(conf)
	for i, m := range []string{"one", "two", "three"} {
		x.Buffer.Append(entry(logs.Info, m))
		if s := receive(t, got); s != m {
			t.Errorf("got %q, want %q", s, m)
		}
		if i == 1 {
			time.Sleep(50 * time.Millisecond) // until the message counts as sent
			conf.Syslog = []Syslog{conf.Syslog[0]}
			conf.Syslog[0].Level = logs.Info
			x.Configure(conf)
		}
	}
}

func TestLoki(t *testing.T) {
	got := make(chan string, 10)
	var mu sync.Mutex
	failures := []int{503, 401}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if len(failures) > 0 {
			w.WriteHeader(failures[0])
			failures = failures[1:]
			return
		}
		user, password, _ := r.BasicAuth()
		z, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		b, _ := io.ReadAll(z)
		got <- r.URL.Path + " " + user + ":" + password + " " + r.Header.Get("X-Scope-OrgID") + " " + strings.TrimSpace(string(b))
	}))
	defer s.Close()
	x := exporter(t)
	x.Buffer.Append(entry(logs.Info, "a"))
	x.Buffer.Append(entry(logs.Info, "b"))
	x.Buffer.Append(entry(logs.Error, "c"))
	x.Configure(Config{Hostname: "r1", BufferSize: logs.DefaultSize, Loki: []Loki{{
		Name: "g", Endpoint: Endpoint{URL: s.URL, Username: "u", Password: "p", Tenant: "t"},
		Selection: Selection{Level: logs.Debug, Sources: []string{logs.Bird}}, Labels: []metrics.Label{{Name: "site", Value: "fra1"}},
	}}})
	want := `/loki/api/v1/push u:p t {"streams":[` +
		`{"stream":{"instance":"r1","job":"axion","level":"info","site":"fra1","source":"bird"},"values":[["1000005000","a"],["1000005000","b"]]},` +
		`{"stream":{"instance":"r1","job":"axion","level":"error","site":"fra1","source":"bird"},"values":[["1000005000","c"]]}]}`
	if g := receive(t, got); g != want {
		t.Errorf("got  %s\nwant %s", g, want)
	}
	time.Sleep(20 * time.Millisecond)
	// One message about the failure, one about the recovery.
	own, _ := x.Buffer.Last(t.Context(), logs.Filter{Level: logs.Debug, Sources: []string{logs.Axion}}, 99)
	if b, _ := json.Marshal(own); len(own) != 2 || !strings.Contains(own[0].Message, "503") || !strings.Contains(own[1].Message, "works again") {
		t.Errorf("logged %s", b)
	}
}

func TestRemoteWrite(t *testing.T) {
	got := make(chan string, 1000)
	first := true
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if first { // refused for good, must not block the queue
			first = false
			http.Error(w, "out of order", http.StatusBadRequest)
			return
		}
		b, _ := io.ReadAll(r.Body)
		b, err := snappy.Decode(nil, b)
		if err != nil {
			t.Error(err)
		}
		got <- r.URL.Path + " " + r.Header.Get("Authorization") + " " + string(b)
	}))
	defer s.Close()
	x := exporter(t)
	r := RemoteWrite{Name: "p", Endpoint: Endpoint{URL: s.URL + "/api/prom/push", BearerToken: "tok"}, Interval: 20 * time.Millisecond}
	conf := Config{Hostname: "r1", BufferSize: logs.DefaultSize, Prometheus: []RemoteWrite{r}}
	x.Configure(conf)
	for range 2 {
		g := receive(t, got)
		for _, want := range []string{"/api/prom/push Bearer tok ", "axion_up", "instance", "r1", "job"} {
			if !strings.Contains(g, want) {
				t.Errorf("%q is missing in %q", want, g)
			}
		}
	}
	running := x.tasks["remote-write p"]
	x.Configure(conf)
	if x.tasks["remote-write p"] != running {
		t.Error("restarted without a change")
	}
	own, _ := x.Buffer.Last(t.Context(), logs.Filter{Level: logs.Error}, 99)
	if len(own) != 1 || !strings.Contains(own[0].Message, "out of order") {
		t.Errorf("logged %+v", own)
	}
}

// TestInstance: all series say which router they are from, by the label that
// Prometheus uses for it, and logs have the same.
func TestInstance(t *testing.T) {
	for _, test := range []struct {
		labels []metrics.Label
		want   string
	}{{nil, "r1"}, {[]metrics.Label{{Name: "instance", Value: "own"}}, "own"}} {
		ctx, cancel := context.WithCancel(t.Context())
		got := make(chan string, 1000)
		s := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			b, _ = snappy.Decode(nil, b)
			got <- string(b)
		}))
		go shipMetrics(ctx, RemoteWrite{Hostname: "r1", Endpoint: Endpoint{URL: s.URL}, Interval: time.Hour, Labels: test.labels}, func(context.Context) *metrics.Set {
			m := &metrics.Set{}
			m.Add("axion_up", metrics.Gauge, "", 1)
			m.Add("axion_interface_up", metrics.Gauge, "", 1, "routing_instance", "red")
			return m
		}, slog.New(slog.DiscardHandler))
		label := "\x0a\x08instance\x12" + string(rune(len(test.want))) + test.want
		if g := receive(t, got); strings.Count(g, label) != 2 || strings.Count(g, "\x08instance") != 2 || !strings.Contains(g, "routing_instance\x12\x03red") {
			t.Errorf("%s: %q", test.want, g)
		}
		cancel()
		s.Close()
		l := Loki{Hostname: "r1", Labels: test.labels}
		if g := l.streams([]logs.Entry{entry(logs.Info, "a")})[0].Stream["instance"]; g != test.want {
			t.Errorf("logs are from %s, not %s", g, test.want)
		}
	}
}

func TestMetricsBacklog(t *testing.T) {
	r := RemoteWrite{Endpoint: Endpoint{URL: "http://127.0.0.1:1"}, Interval: time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	n := 0
	shipMetrics(ctx, r, func(context.Context) *metrics.Set { n++; return &metrics.Set{} }, slog.New(slog.DiscardHandler))
	if n <= backlog+1 {
		t.Errorf("collecting stopped after %d", n)
	}
}

func TestWithPath(t *testing.T) {
	for in, want := range map[string]string{
		"https://a": "https://a/push", "https://a:1/": "https://a:1/push", "https://a/x": "https://a/x", "%": "%",
	} {
		if got := withPath(in, "/push"); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

func TestDestinationsUseTheirInstance(t *testing.T) {
	testutil.RequireNamespace(t)
	// Binding to an instance that is not there says so, which shows that it is
	// tried; whether bound connections arrive is tested in package outbound.
	s := syslogConn{Syslog: Syslog{Address: "192.0.2.1:514", Transport: UDP, Instance: "absent"}}
	if _, err := s.dial(context.Background()); err == nil || !strings.Contains(err.Error(), "no such device") {
		t.Errorf("syslog: %v", err)
	}
	e := Endpoint{URL: "http://192.0.2.1", Instance: "absent"}
	if err := e.post(context.Background(), "/", nil); err == nil || !strings.Contains(err.Error(), "no such device") {
		t.Errorf("HTTP: %v", err)
	}
}
