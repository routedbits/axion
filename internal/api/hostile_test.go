package api_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/metrics"
)

// SSH sessions use the local socket, where everybody is root before there are
// users. That must not be so for those who came when there were some.
func TestLoginsDoNotBecomeRoot(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	r.want(200, r.do(r.local, "read-only", "GET", "/v1/session", ""), `"class":"read-only"`)
	err := r.srv.Engine.Edit("", func(c *config.Node) error { return c.Delete([]string{"system"}) })
	if err == nil {
		err = r.srv.Engine.Commit(context.Background(), engine.CommitOptions{})
	}
	if err != nil {
		t.Fatal(err)
	}
	r.want(401, r.do(r.local, "read-only", "GET", "/v1/session", ""), "")
	r.want(200, r.do(r.local, "", "GET", "/v1/session", ""), `"user":"root"`)
}

func TestLoginTakesLittle(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	r.want(413, r.do(r.remote, "", "POST", "/v1/login", `{"user":"`+strings.Repeat("x", 10<<10)+`"}`), "too large")
	r.do(r.remote, "", "POST", "/v1/login", `{"user":"`+strings.Repeat("x", 3<<10)+`","password":"x"}`)
	last, _ := r.Log.Last(t.Context(), logs.All, 1)
	if len(last) == 1 && len(last[0].Message) > 500 {
		t.Errorf("logged %d bytes", len(last[0].Message))
	}
}

// One user cannot take all streams.
func TestStreamPlacesForOthers(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	srv := httptest.NewServer(r.remote)
	t.Cleanup(srv.Close)
	status := func(token string) int {
		_, resp := open(t, srv, token, "/v1/logs?follow=1")
		return resp.StatusCode
	}
	for i := range 9 {
		if got, want := status("read-only"), map[bool]int{true: 200, false: 503}[i < 8]; got != want {
			t.Fatalf("stream %d: %d", i+1, got)
		}
	}
	if got := status("super-user"); got != 200 {
		t.Errorf("others get %d", got)
	}
	srv.CloseClientConnections()
}

// A client that does not read must not keep its place after it has lost its
// rights.
func TestStuckStreamEnds(t *testing.T) {
	r := newRig(t)
	r.srv.RevokeInterval = 20 * time.Millisecond
	r.withTokens()
	running := atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		running.Add(1)
		defer running.Add(-1)
		r.remote.ServeHTTP(w, q)
	}))
	t.Cleanup(srv.Close)
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_, _ = fmt.Fprint(c, "GET /v1/logs?follow=1 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer read-only\r\n\r\n")
	for range 8000 { // more than the sockets take
		r.Log.Append(logs.Entry{Time: time.Now(), Source: "x", Message: strings.Repeat("x", 2000)})
	}
	time.Sleep(300 * time.Millisecond)
	if running.Load() != 1 {
		t.Fatal("the stream has ended already")
	}
	r.want(204, r.do(r.remote, "super-user", "PATCH", "/v1/config/candidate", `{"operations":[{"op":"delete","path":["system","services","api","token","read-only"]}]}`), "")
	r.want(204, r.do(r.remote, "super-user", "POST", "/v1/config/commit", `{}`), "")
	for range 300 {
		if running.Load() == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("the stream goes on")
}

func TestMetricsAreShared(t *testing.T) {
	r := newRig(t)
	var n atomic.Int32
	r.srv.Collect = func(context.Context) *metrics.Set { n.Add(1); return &metrics.Set{} }
	h := r.srv.MetricsHandler()
	for range 50 {
		r.want(200, r.do(h, "", "GET", "/metrics", ""), "")
	}
	if n.Load() > 5 {
		t.Errorf("collected %d times", n.Load())
	}
}

// Those who only connect do not keep out those who log in.
func TestIdleConnections(t *testing.T) {
	cert, fingerprint, err := api.Certificate(t.TempDir() + "/tls.pem")
	if err != nil || fingerprint == "" {
		t.Fatal(err)
	}
	r := newRig(t)
	r.withTokens()
	log := slog.New(slog.DiscardHandler)
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := free.Addr().String()
	_ = free.Close()
	l := &api.Listeners{Server: api.HTTPServer(r.remote, log), TLS: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}, Log: log}
	if err := l.Listen([]string{address}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Listen(nil) }()
	from := func(host int) *net.Dialer {
		return &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, byte(host))}}
	}
	client := &http.Client{Transport: &http.Transport{DialContext: from(200).DialContext, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	ask := func() error {
		req, err := http.NewRequest("GET", "https://"+address+"/v1/session", nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer read-only")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.Body.Close()
	}
	if err := ask(); err != nil {
		t.Fatal(err)
	}
	alive := func(c net.Conn) bool {
		_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, err := c.Read(make([]byte, 1))
		ne, ok := err.(net.Error) //nolint:errorlint // straight from the connection
		return ok && ne.Timeout()
	}
	var idle []net.Conn
	for i := range 200 { // from several addresses, each below its own limit
		c, err := from(10+i/20).Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		idle = append(idle, c)
	}
	if alive(idle[0]) || !alive(idle[199]) {
		t.Error("the oldest must make room for the newest")
	}
	if err := ask(); err != nil { // on the connection that it has
		t.Error(err)
	}
	client.CloseIdleConnections()
	if err := ask(); err != nil {
		t.Errorf("a new client: %v", err)
	}
	open := 0
	for range 50 {
		c, err := from(99).Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		if alive(c) {
			open++
		}
	}
	if open != 32 {
		t.Errorf("one address has %d connections", open)
	}
}

func TestCandidateAndRevisionBelongTogether(t *testing.T) {
	r := newRig(t)
	stop := make(chan struct{})
	done := make(chan struct{})
	name := func(rev uint64) string { return fmt.Sprintf("h%d", rev) }
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_, rev := r.srv.Engine.Candidate()
			_ = r.srv.Engine.Edit("", func(c *config.Node) error { return c.Set([]string{"system", "host-name", name(rev + 1)}) })
		}
	}()
	time.Sleep(10 * time.Millisecond)
	for range 3000 {
		w := r.do(r.local, "", "GET", "/v1/config?source=candidate", "")
		if rev := w.Header().Get("Axion-Revision"); !bytes.Contains(w.Body.Bytes(), []byte("host-name h"+rev+";")) {
			t.Errorf("revision %s: %s", rev, w.Body)
			break
		}
	}
	close(stop)
	<-done
}
