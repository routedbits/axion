package api_test

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jvoss/axion/internal/api"
	"github.com/jvoss/axion/internal/logs"
)

func TestLogSearch(t *testing.T) {
	r := newRig(t)
	get := func(q string) *httptest.ResponseRecorder { return r.do(r.local, "", "GET", "/v1/logs?"+q, "") }
	r.want(200, get(""), `"message":"one"`)
	r.want(200, get("source=axion&source=bird&limit=1"), `"message":"three"`)
	if w := get("level=error"); strings.Contains(w.Body.String(), "one") {
		t.Errorf("not filtered: %s", w.Body)
	}
	r.want(200, get("since=1h"), "[]")
	r.want(200, get("since=2026-01-02T03:04:02Z"), "three")
	for _, q := range []string{"level=loud", "match=(", "since=x", "limit=x", "limit=99999"} {
		r.want(400, get(q), "")
	}
}

// open starts a request whose answer does not end.
func open(t *testing.T, srv *httptest.Server, token, path string) (*bufio.Scanner, *http.Response) {
	t.Helper()
	req, err := http.NewRequest("GET", srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return bufio.NewScanner(resp.Body), resp
}

func TestFollowLogs(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	srv := httptest.NewServer(r.remote)
	t.Cleanup(srv.Close) // after the streams
	lines, _ := open(t, srv, "read-only", "/v1/logs?follow=1&limit=1")
	next := func(want string) {
		t.Helper()
		if !lines.Scan() || !strings.Contains(lines.Text(), want) {
			t.Fatalf("got %q, want %q (%v)", lines.Text(), want, lines.Err())
		}
	}
	next("three")
	r.Log.Append(logs.Entry{Time: time.Now(), Source: "x", Message: "news"})
	next("news")
}

func TestStreamsAreLimited(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	srv := httptest.NewServer(r.remote)
	t.Cleanup(srv.Close) // after the streams
	for i := range 33 {
		_, resp := open(t, srv, "read-only", "/v1/logs?follow=1")
		if want := map[bool]int{true: 200, false: 503}[i < 32]; resp.StatusCode != want {
			t.Fatalf("stream %d: %s", i+1, resp.Status)
		}
	}
	srv.CloseClientConnections()
}

func TestProbe(t *testing.T) {
	r := newRig(t)
	do := func(body string) *httptest.ResponseRecorder { return r.do(r.local, "", "POST", "/v1/probe", body) }
	w := do(`{"target":"192.0.2.9","count":1,"hops":5}`)
	r.want(200, w, `{"target":"192.0.2.9"}`+"\n")
	r.want(200, w, `{"host":{"address":"192.0.2.9","as":"65001"}}`)
	r.want(200, w, `"kind":"ttl-exceeded"`)
	if r.Probed.Target != netip.MustParseAddr("192.0.2.9") || r.Probed.Hops != 5 || r.Probed.Device != "" {
		t.Errorf("options %+v", r.Probed)
	}
	r.want(400, do(`{"target":"192.0.2.9","instance":"red"}`), `no routing instance \"red\"`)
	r.want(400, do(`{"target":"r.example","family":"ipx"}`), "unknown family")
	r.want(400, do(`{"target":"r.example"}`), "no DNS here")
	r.want(400, do(`{`), "")
}

func TestProbeInInstance(t *testing.T) {
	r := newRig(t)
	r.want(204, r.do(r.local, "", "PATCH", "/v1/config/candidate", `{"operations":[{"op":"set","path":["routing-instances","red"]}]}`), "")
	r.want(204, r.do(r.local, "", "POST", "/v1/config/commit", `{}`), "")
	r.want(200, r.do(r.local, "", "POST", "/v1/probe", `{"target":"192.0.2.9","count":1,"instance":"red"}`), "reply")
	if r.Probed.Device != "vrf-red" {
		t.Errorf("device %q", r.Probed.Device)
	}
	r.want(200, r.do(r.local, "", "GET", "/v1/routes?instance=red", ""), "")
	if r.Query.Instance != "red" {
		t.Errorf("query %+v", r.Query)
	}
	r.want(400, r.do(r.local, "", "GET", "/v1/routes?instance=blue", ""), "no routing instance")
}

func TestCapture(t *testing.T) {
	r := newRig(t)
	get := func(q string) *httptest.ResponseRecorder {
		return r.do(r.local, "", "GET", "/v1/capture?"+q, "")
	}
	r.want(200, get("interface=eth0&count=2&filter="+url.QueryEscape("-w /etc/x")), "Filter:-w /etc/x Count:2")
	if ct := get("interface=eth0&format=pcap").Header().Get("Content-Type"); ct != "application/vnd.tcpdump.pcap" {
		t.Errorf("content type %q", ct)
	}
	r.want(400, get("interface=any"), "no interface")
	r.want(400, get("interface=eth0&count=-1"), "not a number")
}

func TestOperations(t *testing.T) {
	r := newRig(t)
	do := func(method, path, body string) *httptest.ResponseRecorder {
		return r.do(r.local, "", method, path, body)
	}
	r.want(204, do("POST", "/v1/bgp/clear", `{"neighbor":"192.0.2.2","soft":true}`), "")
	r.want(400, do("POST", "/v1/bgp/clear", `{"neighbor":"192.0.2.9"}`), "no neighbor")
	r.want(400, do("POST", "/v1/bgp/clear", `{`), "")
	r.want(404, do("POST", "/v1/services/x/restart", ""), "no such service")
	r.want(200, do("POST", "/v1/system/software/fetch", `{"url":"https://example.org/i"}`), "9.9")
	r.want(400, do("POST", "/v1/system/software/fetch", `[]`), "")
	if got := strings.Join(r.Calls, ","); got != `clear "" 192.0.2.2 true,fetch https://example.org/i` {
		t.Errorf("calls %s", got)
	}
}

func TestMetricsNeedNoLoginOnTheirOwnListener(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	h := r.srv.MetricsHandler()
	w := r.do(h, "", "GET", "/metrics", "")
	r.want(200, w, "axion_info{")
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("content type %q", ct)
	}
	r.want(404, r.do(h, "", "GET", "/v1/config", ""), "")
}

func TestBannerIsPublic(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	r.want(200, r.do(r.remote, "", "GET", "/v1/banner", ""), `{"text":""}`)
}

func TestStreamEndsWithItsUser(t *testing.T) {
	defer api.SetRevokeInterval(20 * time.Millisecond)()
	r := newRig(t)
	r.withTokens()
	srv := httptest.NewServer(r.remote)
	t.Cleanup(srv.Close) // after the streams
	lines, _ := open(t, srv, "read-only", "/v1/logs?follow=1&limit=1")
	if !lines.Scan() {
		t.Fatal(lines.Err())
	}
	r.want(204, r.do(r.remote, "super-user", "PATCH", "/v1/config/candidate", `{"operations":[{"op":"delete","path":["system","services","api","token","read-only"]}]}`), "")
	r.want(204, r.do(r.remote, "super-user", "POST", "/v1/config/commit", `{}`), "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ended := make(chan struct{})
	go func() {
		for lines.Scan() {
			_, _ = io.Discard.Write(lines.Bytes())
		}
		close(ended)
	}()
	select {
	case <-ended:
	case <-ctx.Done():
		t.Error("the stream continues after its token was deleted")
	}
}
