package api_test

import (
	"bufio"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
)

func TestLogoutOthers(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	var s api.Session
	if err := json.Unmarshal(r.do(r.remote, "", "POST", "/v1/login", `{"user":"jo","password":"correct-horse"}`).Body.Bytes(), &s); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(r.remote)
	t.Cleanup(srv.Close)
	_, resp := open(t, srv, s.Token, "/v1/logs?follow=1")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for l := bufio.NewScanner(resp.Body); l.Scan(); {
		}
	}()
	logout := func(token, body string) *httptest.ResponseRecorder {
		return r.do(r.remote, token, "POST", "/v1/users/logout", body)
	}
	r.want(400, logout("super-user", `{}`), "either the ID of a login or a user")
	r.want(400, logout("super-user", `{"id":1,"user":"jo"}`), "either the ID of a login or a user")
	r.want(404, logout("super-user", `{"id":99}`), "no such login")
	r.want(400, logout(s.Token, `{"id":1}`), "your own login")
	// Requests that wait for the end are limited: those beyond that are answered at once.
	waiting := make(chan int, 20)
	for range cap(waiting) {
		go func() { waiting <- r.do(r.remote, s.Token, "GET", "/v1/session?wait=true", "").Code }()
	}
	for range 4 {
		if code := <-waiting; code != 200 {
			t.Errorf("one too many: %d", code)
		}
	}
	select {
	case code := <-waiting:
		t.Errorf("it did not wait: %d", code)
	case <-time.After(200 * time.Millisecond):
	}
	r.want(200, logout("super-user", `{"user":"jo"}`), `{"ended":1}`)
	for range cap(waiting) - 4 {
		if code := <-waiting; code != 401 {
			t.Errorf("after the end: %d", code)
		}
	}
	select {
	case <-done: // long before the rights are checked again
	case <-time.After(3 * time.Second):
		t.Error("the stream goes on")
	}
	r.want(401, r.do(r.remote, s.Token, "GET", "/v1/session", ""), "logged out by token:super-user")
}
