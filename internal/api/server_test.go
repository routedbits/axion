package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/apitest"
	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/engine"
)

type rig struct {
	t *testing.T
	*apitest.Machine
	srv    *api.Server
	remote http.Handler
	local  http.Handler
}

func newRig(t *testing.T) *rig {
	s, m := apitest.New(t)
	h := s.Handler()
	return &rig{t, m, s, h, api.Local(h)}
}

func (r *rig) do(h http.Handler, token, method, path, body string) *httptest.ResponseRecorder {
	r.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if method+path == "POST/v1/config/lock" { // lasts until the client leaves
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		req = req.WithContext(ctx)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func (r *rig) want(status int, w *httptest.ResponseRecorder, contains string) {
	r.t.Helper()
	if w.Code != status || !strings.Contains(w.Body.String(), contains) {
		r.t.Errorf("got %d %s, want %d and %q", w.Code, w.Body, status, contains)
	}
}

// withTokens commits one API token per class, named after it.
func (r *rig) withTokens() {
	r.t.Helper()
	err := r.srv.Engine.Edit("", func(c *config.Node) error {
		text := "system { login { user jo { class super-user; authentication { plain-text-password correct-horse; } } } services { api { enable; "
		for _, class := range auth.ClassNames() {
			text += "token " + class + " { class " + class + "; hash " + auth.HashToken(class) + "; } "
		}
		return c.ParseText(text + "} } }")
	})
	if err == nil {
		err = r.srv.Engine.Commit(context.Background(), engine.CommitOptions{})
	}
	if err != nil {
		r.t.Fatal(err)
	}
	r.Calls = nil
}

func TestEveryRouteEnforcesItsClass(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	const ro, op, su = "read-only", "operator", "super-user"
	routes := map[string]string{
		"POST /v1/logout": ro, "GET /v1/session": ro, "GET /v1/config": ro, "GET /v1/config/diff": ro, "GET /v1/config/history": ro,
		"GET /v1/config/complete": ro, "GET /v1/config/schema": ro, "PATCH /v1/config/candidate": su, "POST /v1/config/candidate/fetch": su, "PUT /v1/config/candidate": su, "POST /v1/config/check": su,
		"POST /v1/config/commit": su, "GET /v1/config/lock": ro, "POST /v1/config/lock": su, "DELETE /v1/config/lock": su, "POST /v1/config/rollback": su, "GET /v1/interfaces": ro, "GET /v1/offloads": ro, "GET /v1/wireguard": ro,
		"POST /v1/wireguard/keypair": ro, "GET /v1/bgp/sessions": ro, "GET /v1/routes": ro, "GET /v1/firewall/filters": ro, "GET /v1/nat/rules": ro, "GET /v1/nat/translations": ro,
		"GET /v1/system": ro, "GET /v1/system/certificates": ro, "GET /v1/system/certificate-authorities": ro, "GET /v1/system/backup": ro, "GET /v1/system/dynamic-dns": ro, "POST /v1/system/dynamic-dns/edge1.example.net/update": su, "GET /v1/system/lockouts": ro, "GET /v1/users": ro, "POST /v1/users/logout": su, "GET /v1/system/memory": ro, "GET /v1/maintenance": ro, "POST /v1/maintenance/start": op, "POST /v1/maintenance/restart": op, "POST /v1/maintenance/close-sessions": op, "POST /v1/maintenance/stop": op, "GET /v1/system/clock": ro, "POST /v1/system/clock": su, "GET /v1/system/packages": ro, "POST /v1/system/memory/resume": op, "POST /v1/system/lockouts/clear": op, "POST /v1/system/backup/repo/push": su, "POST /v1/system/certificates/web/renew": op, "GET /v1/logs": ro, "GET /v1/neighbors": ro, "POST /v1/neighbors/clear": op, "GET /v1/dhcp": ro, "GET /v1/dhcp/relay": ro, "GET /v1/pluggables": ro,
		"GET /v1/services": ro, "POST /v1/services/bird/restart": op, "GET /v1/routes/summary": ro, "GET /v1/routes/checks": ro, "GET /v1/lldp/neighbors": ro, "GET /v1/vrrp": ro, "GET /v1/sflow": ro, "GET /v1/speed-test": ro, "GET /v1/routes/connections": ro, "GET /v1/router-advertisements": ro, "GET /v1/rpki/prefixes": ro, "POST /v1/rpki/clear": op, "POST /v1/bgp/clear": op, "GET /v1/metrics": ro,
		"GET /v1/dns": ro, "GET /v1/dns/zones/ns1/example.net": ro, "PUT /v1/dns/zones/ns1/example.net": su, "DELETE /v1/dns/zones/ns1/example.net": su,
		"GET /v1/dns/zones/ns1/example.net/history": ro, "POST /v1/dns/zones/ns1/example.net/rollback": su, "POST /v1/dns/zones/ns1/example.net/records": su,
		"GET /v1/nat64": ro, "GET /v1/nat64/clients": ro,
		"GET /v1/mac-addresses":  ro,
		"GET /v1/firewall/rules": su, "POST /v1/probe": op, "GET /v1/capture": op, "POST /v1/speed-test": op, "POST /v1/system/software/fetch": su, "POST /v1/system/reboot": op, "POST /v1/system/poweroff": op,
		"POST /v1/system/api-token": su, "GET /v1/system/disks": op, "GET /v1/system/hardware": ro, "POST /v1/system/install": su, "GET /v1/system/software": ro,
		"PUT /v1/system/software": su, "POST /v1/system/software/rollback": su, "POST /v1/system/software/select": su,
	}
	docs, err := os.ReadFile("../../docs/api.md")
	if err != nil {
		t.Fatal(err)
	}
	for route, need := range routes {
		route = strings.NewReplacer("/bird/", "/{name}/", "/web/", "/{name}/", "/repo/", "/{name}/", "/edge1.example.net/", "/{name}/", "/ns1/example.net", "/{server}/{zone}").Replace(route)
		if !strings.Contains(string(docs), fmt.Sprintf("| `%s` | %s |", route, need)) {
			t.Errorf("docs/api.md does not describe %s with class %s", route, need)
		}
	}
	below := map[string]string{ro: "", op: ro, su: op}
	for route, need := range routes {
		method, path, _ := strings.Cut(route, " ")
		for _, h := range []http.Handler{r.remote, r.local} { // the console has no privilege once users exist
			if w := r.do(h, "", method, path, "{}"); w.Code != http.StatusUnauthorized {
				t.Errorf("%s without token: %d", route, w.Code)
			}
		}
		if b := below[need]; b != "" {
			if w := r.do(r.remote, b, method, path, "{}"); w.Code != http.StatusForbidden {
				t.Errorf("%s as %s: %d", route, b, w.Code)
			}
		}
		if len(r.Calls) > 0 {
			t.Fatalf("%s had an effect without permission: %v", route, r.Calls)
		}
		if w := r.do(r.remote, need, method, path, "{}"); w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden || w.Code == http.StatusNotFound {
			t.Errorf("%s as %s: %d %s", route, need, w.Code, w.Body)
		}
		r.Calls = nil
	}
}

func TestSerialNumbersAreNotForEverybody(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	r.want(200, r.do(r.remote, "operator", "GET", "/v1/system/hardware", ""), `"serial_number":"S1"`)
	if w := r.do(r.remote, "read-only", "GET", "/v1/system/hardware", ""); w.Code != 200 || strings.Contains(w.Body.String(), "serial") {
		t.Errorf("read-only users see %d %s", w.Code, w.Body)
	}
}

func TestConsoleIsOpenOnlyWithoutUsers(t *testing.T) {
	r := newRig(t)
	r.want(200, r.do(r.local, "", "GET", "/v1/session", ""), `"class":"super-user"`)
	r.want(401, r.do(r.remote, "", "GET", "/v1/session", ""), "authentication required")
	r.withTokens()
	r.want(401, r.do(r.local, "", "GET", "/v1/session", ""), "authentication required")
}

func TestLoginSession(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	r.want(401, r.do(r.remote, "", "POST", "/v1/login", `{"user":"jo","password":"wrong"}`), "login incorrect")
	w := r.do(r.remote, "", "POST", "/v1/login", `{"user":"jo","password":"correct-horse"}`)
	var s api.Session
	if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil || s.Token == "" {
		t.Fatal(w.Body, err)
	}
	r.want(200, r.do(r.remote, s.Token, "GET", "/v1/session", ""), `"user":"jo"`)
	r.want(204, r.do(r.remote, s.Token, "POST", "/v1/logout", ""), "")
	r.want(401, r.do(r.remote, s.Token, "GET", "/v1/session", ""), "")
}

func TestConfigurationLifeCycle(t *testing.T) {
	r := newRig(t)
	do := func(method, path, body string) *httptest.ResponseRecorder {
		return r.do(r.local, "", method, path, body)
	}

	r.want(204, do("PATCH", "/v1/config/candidate", `{"operations":[{"op":"set","path":["system","host-name","r1"]},{"op":"set","path":["system","name-server","192.0.2.53"]}]}`), "")
	r.want(400, do("PATCH", "/v1/config/candidate", `{"operations":[{"op":"delete","path":["system","host-name"]},{"op":"set","path":["bogus"]}]}`), "unknown statement")
	r.want(200, do("GET", "/v1/config?source=candidate&path=system&path=host-name", ""), "host-name r1;")
	r.want(200, do("GET", "/v1/config/diff", ""), "+      host-name r1;\n")
	r.want(200, do("GET", "/v1/config", ""), "")

	rev := do("GET", "/v1/config?source=candidate", "").Header().Get("Axion-Revision")
	r.want(204, do("PUT", "/v1/config/candidate?mode=merge&format=set", "set system host-name r2"), "")
	r.want(409, do("POST", "/v1/config/commit", `{"revision":`+rev+`}`), "changed by someone else")
	r.want(204, do("POST", "/v1/config/check", ""), "")
	r.want(204, do("POST", "/v1/config/commit", `{"comment":"first"}`), "")
	r.want(200, do("GET", "/v1/config?format=set", ""), "set system host-name r2\nset system name-server 192.0.2.53\n")
	r.want(200, do("GET", "/v1/config/history", ""), `"id":0`)

	r.want(204, do("PUT", "/v1/config/candidate", "system { host-name r3; }"), "")
	r.want(204, do("POST", "/v1/config/commit", `{"confirm_minutes":5}`), "")
	r.want(200, do("GET", "/v1/system", ""), "commit_confirm_deadline")
	r.want(200, do("GET", "/v1/config?format=json", ""), `{"system":{"host-name":"r3"}}`)
	r.want(204, do("POST", "/v1/config/commit", `{}`), "")
	r.want(204, do("POST", "/v1/config/rollback", `{"id":1}`), "")
	r.want(200, do("GET", "/v1/config/diff?from=0&to=candidate", ""), "+  host-name r2;")

	r.want(204, do("PUT", "/v1/config/candidate", "system { login { user jo { class operator; } } }"), "")
	r.want(422, do("POST", "/v1/config/commit", `{}`), "at least one user")
	r.want(422, do("POST", "/v1/config/check", ``), "at least one user")

	// Somebody can repair that by sending the zone.
	r.want(409, do("POST", "/v1/dns/zones/ns1/damaged.example/records", `{"change":"delete","name":"www","type":"A"}`), "damaged")
}

func TestReorderTerms(t *testing.T) {
	r := newRig(t)
	r.want(204, r.do(r.local, "", "PUT", "/v1/config/candidate", "policy-options { policy-statement P { term a; term b; } }"), "")
	r.want(204, r.do(r.local, "", "PATCH", "/v1/config/candidate", `{"operations":[{"op":"before","path":["policy-options","policy-statement","P","term","b"],"ref":"a"}]}`), "")
	r.want(200, r.do(r.local, "", "GET", "/v1/config?source=candidate", ""), "term b;\n        term a;")
}

func TestSecretsAreHiddenFromLowerClasses(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	for _, path := range []string{"/v1/config", "/v1/config?format=set", "/v1/config?format=json"} {
		r.want(200, r.do(r.remote, "super-user", "GET", path, ""), "$pbkdf2")
		w := r.do(r.remote, "operator", "GET", path, "")
		if r.want(200, w, "SECRET-DATA"); strings.Contains(w.Body.String(), "$pbkdf2") {
			t.Errorf("%s leaks", path)
		}
	}
}

func TestBadRequests(t *testing.T) {
	r := newRig(t)
	for _, tt := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", "/v1/config?source=x", "", 400},
		{"GET", "/v1/config?source=99", "", 404},
		{"GET", "/v1/config?format=xml", "", 400},
		{"GET", "/v1/config?path=bogus", "", 400},
		{"GET", "/v1/config?path=system", "", 404},
		{"GET", "/v1/config?path=bogus&format=json", "", 400},
		{"GET", "/v1/config?path=system&format=json", "", 404},
		{"GET", "/v1/config?path=system&format=set", "", 400},
		{"GET", "/v1/config/diff?from=x", "", 400},
		{"PATCH", "/v1/config/candidate", `{"operations":[{"op":"frob"}]}`, 400},
		{"PATCH", "/v1/config/candidate", `{"unknown":1}`, 400},
		{"PATCH", "/v1/config/candidate", `{`, 400},
		{"PUT", "/v1/config/candidate", "bogus;", 400},
		{"PUT", "/v1/config/candidate?mode=x", "", 400},
		{"PUT", "/v1/config/candidate?format=x", "", 400},
		{"PUT", "/v1/config/candidate", strings.Repeat("#", 9<<20), 413},
		{"POST", "/v1/config/commit", `x`, 400},
		{"POST", "/v1/config/commit", `{"confirm_minutes":-1}`, 400},
		{"POST", "/v1/config/rollback", `{"id":7}`, 404},
		{"POST", "/v1/config/rollback", `x`, 400},
		{"POST", "/v1/system/install", `x`, 400},
		{"POST", "/v1/system/install", `{"disk":"vdz"}`, 500},
		{"POST", "/v1/login", `x`, 400},
		{"GET", "/v1/routes?limit=0", "", 400},
		{"GET", "/v1/routes?limit=10001", "", 400},
		{"GET", "/v1/nat/translations?limit=0", "", 400},
		{"GET", "/v1/rpki/prefixes?limit=0", "", 400},
		{"GET", "/v1/rpki/prefixes?as=AS1", "", 400},
		{"GET", "/v1/rpki/prefixes?server=nobody", "", 400},
		{"GET", "/v1/nat/translations?address=x", "", 400},
		{"GET", "/v1/routes?for=bogus", "", 400},
		{"GET", "/v1/routes?as-path=", "", 400},
		{"GET", "/v1/nope", "", 404},
	} {
		if w := r.do(r.local, "", tt.method, tt.path, tt.body); w.Code != tt.status {
			t.Errorf("%s %s: %d %s, want %d", tt.method, tt.path, w.Code, w.Body, tt.status)
		}
	}
}

func TestUsers(t *testing.T) {
	r := newRig(t)
	// The console needs no login yet.
	r.want(200, r.do(r.local, "", "GET", "/v1/users", ""), `[{"user":"root","class":"super-user","service":"console","own":true}]`)
	r.withTokens()
	for _, h := range []http.Handler{r.local, r.remote} {
		r.want(200, r.do(h, "", "POST", "/v1/login", `{"user":"jo","password":"correct-horse"}`), "")
	}
	w := r.do(r.remote, "read-only", "GET", "/v1/users", "")
	r.want(200, w, `"service":"console"`)
	r.want(200, w, `"service":"api","from":"192.0.2.1"`)
}

func TestGuessingIsStopped(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	guess := `{"user":"jo","password":"wrong"}`
	for range 6 {
		r.want(401, r.do(r.remote, "", "POST", "/v1/login", guess), "login incorrect")
	}
	r.want(429, r.do(r.remote, "", "POST", "/v1/login", guess), "too many failed logins from this address")
	// Whoever is logged in goes on, and can let the address in again.
	r.want(200, r.do(r.remote, "read-only", "GET", "/v1/system/lockouts", ""), `"locked_until"`)
	r.want(400, r.do(r.remote, "operator", "POST", "/v1/system/lockouts/clear", `{"source":"203.0.113.9"}`), "no failed logins from 203.0.113.9")
	r.want(204, r.do(r.remote, "operator", "POST", "/v1/system/lockouts/clear", `{}`), "")
	r.want(401, r.do(r.remote, "", "POST", "/v1/login", guess), "login incorrect")
}

func TestSecretsOfDownloads(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	var log strings.Builder
	r.srv.Log = slog.New(slog.NewTextHandler(&log, nil))
	for _, u := range []string{"https://user:secret@config.example.net/a", "https://config.example.net/secret?token=secret", "https://user:12/secret@config.example.net/a"} {
		r.want(400, r.do(r.remote, "super-user", "POST", "/v1/config/candidate/fetch", `{"url":"`+u+`"}`), "404")
	}
	if s := log.String(); strings.Contains(s, "secret") || !strings.Contains(s, "from=config.example.net") {
		t.Errorf("log: %s", s)
	}
}

func TestLock(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	const path = "/v1/config/lock"
	r.want(200, r.do(r.remote, "read-only", "GET", path, ""), `{"lock":null}`)
	r.want(409, r.do(r.remote, "super-user", "DELETE", path, ""), "nobody has locked")
	r.want(200, r.do(r.remote, "super-user", "POST", path, ""), `"id":"`)
	r.want(200, r.do(r.remote, "read-only", "GET", path, ""), `{"lock":null}`) // it ended with the request

	l, err := r.srv.Engine.Lock("ann", "192.0.2.7:1")
	if err != nil {
		t.Fatal(err)
	}
	w := r.do(r.remote, "read-only", "GET", path, "")
	if r.want(200, w, `"user":"ann","from":"192.0.2.7:1"`); strings.Contains(w.Body.String(), l.ID) {
		t.Error("everybody can see the ID")
	}
	for _, x := range [][3]string{{"POST", path, ""}, {"PATCH", "/v1/config/candidate", "{}"}, {"PUT", "/v1/config/candidate", ""}, {"POST", "/v1/config/commit", "{}"}, {"POST", "/v1/config/rollback", "{}"}} {
		r.want(423, r.do(r.remote, "super-user", x[0], x[1], x[2]), "locked by ann (192.0.2.7:1)")
	}
	r.want(204, r.do(r.remote, "super-user", "DELETE", path, ""), "")
	r.want(204, r.do(r.remote, "super-user", "PATCH", "/v1/config/candidate", "{}"), "")
}

func TestIdleLogout(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	var log strings.Builder
	r.srv.Log = slog.New(slog.NewTextHandler(&log, nil))
	r.want(204, r.do(r.remote, "super-user", "PATCH", "/v1/config/candidate", `{"operations":[{"op":"set","path":["system","login","idle-timeout","15"]}]}`), "")
	r.want(204, r.do(r.remote, "super-user", "POST", "/v1/config/commit", "{}"), "")
	token, _, _, err := r.srv.Auth.Login(auth.API, "192.0.2.9:4711", "jo", "correct-horse")
	if err != nil {
		t.Fatal(err)
	}
	r.want(200, r.do(r.local, token, "GET", "/v1/session", ""), `"idle_minutes":15`)
	if w := r.do(r.remote, "read-only", "GET", "/v1/session", ""); strings.Contains(w.Body.String(), "idle") {
		t.Errorf("an API token: %s", w.Body)
	}
	r.want(204, r.do(r.local, token, "POST", "/v1/logout?reason=idle", ""), "")
	r.want(401, r.do(r.local, token, "GET", "/v1/session", ""), "")
	if s := log.String(); !strings.Contains(s, "no key was pressed") || !strings.Contains(s, "user=jo service=api from=192.0.2.9") {
		t.Errorf("log: %s", s)
	}
}
