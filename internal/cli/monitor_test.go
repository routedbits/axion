package cli

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
)

// without is a router where some requests fail, or get no answer at all.
func without(t *testing.T, hang bool, paths ...string) (*Shell, *strings.Builder) {
	t.Helper()
	cl, _ := socketFor(t, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, p := range paths {
				if r.URL.Path != p {
					continue
				}
				if hang {
					<-r.Context().Done()
				} else {
					http.Error(w, `{"error":"broken"}`, http.StatusInternalServerError)
				}
				return
			}
			h.ServeHTTP(w, r)
		})
	})
	out := &strings.Builder{}
	return &Shell{Client: cl, Out: out, User: "root", Host: "r1"}, out
}

// TestNoAnswerIsNotZero: what nobody has answered is unknown, and not 0 of 0 in green.
func TestNoAnswerIsNotZero(t *testing.T) {
	for _, x := range []struct {
		name      string
		hang      bool
		paths     []string
		want, not []string
	}{
		{"all is well", false, nil, []string{"links up", "BGP sessions", "IPv4, "}, []string{"no answer about"}},
		{"sessions fail", false, []string{"/v1/bgp/sessions"}, []string{"links up", "IPv6 routes", "! no answer about BGP sessions\n"}, []string{"0/0"}},
		{"services fail", false, []string{"/v1/services", "/v1/system/memory"}, []string{"links up", "! no answer about services, memory protection\n"}, []string{"0/0"}},
		{"interfaces hang", true, []string{"/v1/interfaces"}, []string{"cpu ", "1/2 BGP sessions   1,000,000 IPv4", "! no answer about interfaces\n", "insufficient memory"}, []string{"0/0", "0 bps"}},
		{"BIRD hangs", true, []string{"/v1/bgp/sessions", "/v1/routes/summary", "/v1/maintenance"}, []string{"cpu ", "links up", "! no answer about BGP sessions, routes, maintenance\n", "insufficient memory"}, []string{"0/0", "0 IPv4"}},
		{"the system hangs", true, []string{"/v1/system"}, []string{"links up", "! no answer about the system\n"}, []string{"cpu "}},
	} {
		t.Run(x.name, func(t *testing.T) {
			s, out := without(t, x.hang, x.paths...)
			if x.hang {
				s.patience = 300 * time.Millisecond
			}
			s.welcome(context.Background(), api.Session{})
			for _, w := range x.want {
				if !strings.Contains(out.String(), w) {
					t.Errorf("no %q in:\n%s", w, out)
				}
			}
			for _, n := range x.not {
				if strings.Contains(out.String(), n) {
					t.Errorf("%q in:\n%s", n, out)
				}
			}
		})
	}
}

// TestMonitorDoesNotHang: one request without an answer does not hold up the display.
func TestMonitorDoesNotHang(t *testing.T) {
	s, out := without(t, true, "/v1/interfaces", "/v1/logs")
	s.once, s.patience = true, 300*time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.Run(ctx, "monitor"); err != nil || ctx.Err() != nil {
		t.Fatal(err, ctx.Err())
	}
	for _, want := range []string{"Interfaces\nNo answer.\n", "! no answer about warnings, interfaces\n", "192.0.2.2", "quiet"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
}

func TestMonitorWithoutAnswers(t *testing.T) {
	s, out := without(t, false, "/v1/system", "/v1/interfaces", "/v1/bgp/sessions", "/v1/routes/summary", "/v1/firewall/filters")
	s.once = true
	if err := s.Run(context.Background(), "monitor"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Interfaces\nNo answer.\n", "BGP\nNo answer.\n", "Routes\nNo answer.\n", "Control plane protection\nNo answer.\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	for _, not := range []string{"quiet", "0 IPv4", "cpu"} {
		if strings.Contains(out.String(), not) {
			t.Errorf("%q in:\n%s", not, out)
		}
	}
}
