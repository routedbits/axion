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

	"github.com/routedbits/axion/internal/logs"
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

func TestSearchMTU(t *testing.T) {
	r := newRig(t)
	do := func(body string) *httptest.ResponseRecorder { return r.do(r.local, "", "POST", "/v1/probe", body) }
	w := do(`{"target":"192.0.2.9","path_mtu":true,"source":"192.0.2.1"}`)
	r.want(200, w, `{"target":"192.0.2.9"}`+"\n")
	r.want(200, w, `{"result":{"round":1,"hop":0,"kind":"unreachable","from":"127.0.0.1","size":1500,"detail":"packet too big","mtu":1400}}`)
	if end := `{"path_mtu":{"reached":true,"mtu":1400,"too_large":1401,"interface":"eth0","interface_mtu":1500,"limits":[{"from":"127.0.0.1","mtu":1400}],"complete":true}}` + "\n"; !strings.HasSuffix(w.Body.String(), end) {
		t.Errorf("got %s", w.Body)
	}
	if r.Probed.Source != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("options %+v", r.Probed)
	}
	for _, o := range []string{"hops", "count", "size", "interval_ms"} {
		r.want(400, do(`{"target":"192.0.2.9","path_mtu":true,"`+o+`":200}`), "cannot be combined")
	}
}

func TestProbePaths(t *testing.T) {
	r := newRig(t)
	do := func(body string) *httptest.ResponseRecorder { return r.do(r.local, "", "POST", "/v1/probe", body) }
	w := do(`{"target":"192.0.2.9","paths":2,"port":443,"count":4}`)
	r.want(200, w, `{"result":{"flow":2,"source_port":40002,"round":1,"hop":2,"kind":"ttl-exceeded","from":"198.51.100.2","rtt_ms":1}}`)
	r.want(200, w, `{"result":{"flow":2,"source_port":40002,"round":4,"hop":0,"kind":"timeout"}}`)
	for _, o := range []string{`"path_mtu":true`, `"do_not_fragment":true`, `"size":100`, `"timeout_ms":500`} {
		r.want(400, do(`{"target":"192.0.2.9","paths":2,`+o+`}`), "cannot be combined")
	}
	r.want(400, do(`{"target":"192.0.2.9","paths":33}`), "from 2 to 32")
	r.want(400, do(`{"target":"192.0.2.9","port":443}`), "needs a number of paths")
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
	r.want(204, do("POST", "/v1/rpki/clear", `{"server":"cache"}`), "")
	r.want(400, do("POST", "/v1/rpki/clear", `{"server":"nobody"}`), "no RPKI server")
	r.want(400, do("POST", "/v1/rpki/clear", `{`), "")
	r.want(404, do("POST", "/v1/services/x/restart", ""), "no such service")
	r.want(200, do("POST", "/v1/system/software/fetch", `{"url":"https://example.org/i"}`), "9.9")
	r.want(400, do("POST", "/v1/system/software/fetch", `[]`), "")
	r.want(400, do("POST", "/v1/system/software/select", `{"slot":"c"}`), "a and b")
	r.want(400, do("PUT", "/v1/system/software?stage=maybe", ""), "true or false")
	r.want(204, do("POST", "/v1/maintenance/restart", `{"text":"fans"}`), "")
	r.want(400, do("POST", "/v1/maintenance/restart", `{"neighbor":"192.0.2.2"}`), "only the whole router")
	r.want(400, do("POST", "/v1/maintenance/restart", `{"minutes":-1}`), "from 0 to")
	if got := strings.Join(r.Calls, ","); got != `clear "" 192.0.2.2 true,clear cache cache,fetch https://example.org/i,restart "fans" 10m0s` {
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
	r := newRig(t)
	r.srv.RevokeInterval = 20 * time.Millisecond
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
