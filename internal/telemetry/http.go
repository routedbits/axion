package telemetry

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/golang/snappy"

	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/metrics"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/supervise"
	"github.com/routedbits/axion/internal/vrf"
)

// Endpoint is where and how to push over HTTP.
type Endpoint struct {
	URL                string
	Username, Password string
	BearerToken        string
	Tenant             string // X-Scope-OrgID of Loki and Mimir
	Instance           string // routing instance, "" for the default one
	TLS                outbound.TLS
}

// withPath completes a URL that names only a server.
func withPath(raw, path string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path != "" && u.Path != "/" {
		return raw
	}
	u.Path = path
	return u.String()
}

func (e *Endpoint) post(ctx context.Context, path string, body []byte, headers ...string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, withPath(e.URL, path), bytes.NewReader(body))
	if err != nil {
		return permanent{err}
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	req.Header.Set("User-Agent", "axion")
	if e.Tenant != "" {
		req.Header.Set("X-Scope-OrgID", e.Tenant)
	}
	switch {
	case e.BearerToken != "":
		req.Header.Set("Authorization", "Bearer "+e.BearerToken)
	case e.Username != "":
		req.SetBasicAuth(e.Username, e.Password)
	}
	c := http.Client{Timeout: 30 * time.Second, Transport: outbound.Transport(vrf.Device(e.Instance), e.TLS),
		// Credentials go only where they were configured for.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 300 {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 300)) // only for the message
	err = fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(b)))
	// Wrong credentials can be corrected on the other end, wrong data cannot.
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return permanent{err}
	}
	return err
}

// Loki pushes messages to Grafana Loki.
type Loki struct {
	Name, Hostname string
	Endpoint
	Selection
	Labels []metrics.Label
}

type lokiStream struct {
	Stream map[string]string `json:"stream"`
	Values [][2]string       `json:"values"`
}

func (l *Loki) streams(entries []logs.Entry) []*lokiStream {
	byKey := map[logs.Key]*lokiStream{}
	var out []*lokiStream
	for _, e := range entries {
		k := logs.Key{Source: e.Source, Level: e.Level}
		s := byKey[k]
		if s == nil {
			s = &lokiStream{Stream: map[string]string{"job": "axion", "instance": l.Hostname, "source": e.Source, "level": e.Level.String()}}
			for _, x := range l.Labels {
				s.Stream[x.Name] = x.Value
			}
			byKey[k] = s
			out = append(out, s)
		}
		s.Values = append(s.Values, [2]string{strconv.FormatInt(e.Time.UnixNano(), 10), e.Message})
	}
	return out
}

func (l Loki) send(ctx context.Context, entries []logs.Entry) error {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if err := json.NewEncoder(z).Encode(map[string]any{"streams": l.streams(entries)}); err != nil {
		return permanent{err}
	}
	if err := z.Close(); err != nil {
		return permanent{err}
	}
	return l.post(ctx, "/loki/api/v1/push", b.Bytes(), "Content-Type", "application/json", "Content-Encoding", "gzip")
}

// RemoteWrite pushes metrics with the Prometheus remote write protocol, which
// Prometheus, Mimir, Thanos, VictoriaMetrics and Grafana Cloud accept.
type RemoteWrite struct {
	Name, Hostname string
	Endpoint
	Interval time.Duration
	Labels   []metrics.Label
}

// backlog is how many collections are kept while the destination does not
// answer. At the default interval that is half an hour.
const backlog = 120

func shipMetrics(ctx context.Context, r RemoteWrite, collect func(context.Context) *metrics.Set, log *slog.Logger) {
	var refused time.Time
	queue := make(chan []byte, backlog)
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	collected := supervise.Result("remote-write", func() error {
		extra := slices.Concat(r.Labels, []metrics.Label{{Name: "job", Value: "axion"}, {Name: "instance", Value: cmp.Or(r.Hostname, "axion")}})
		tick := time.NewTicker(r.Interval)
		defer tick.Stop()
		for {
			body := snappy.Encode(nil, collect(ctx).RemoteWrite(time.Now(), extra))
			select {
			case queue <- body:
			default: // full: forget the oldest
				select {
				case <-queue:
				default:
				}
				queue <- body
			}
			select {
			case <-ctx.Done():
				return nil
			case <-tick.C:
			}
		}
	})
	for {
		select {
		case <-collected: // it has ended, because of ctx or a panic
			return
		case body := <-queue:
			retry(ctx, log, &refused, func(ctx context.Context) error {
				return r.post(ctx, "/api/v1/write", body, "Content-Type", "application/x-protobuf",
					"Content-Encoding", "snappy", "X-Prometheus-Remote-Write-Version", "0.1.0")
			})
		}
	}
}
