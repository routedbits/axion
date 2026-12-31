package api_test

import (
	"bufio"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/routedbits/axion/internal/bird"
)

// TestRequestsAreNoCommands: whoever may only look at routes cannot tell BIRD what
// to do.
func TestRequestsAreNoCommands(t *testing.T) {
	r := newRig(t)
	r.withTokens()
	socket := filepath.Join(t.TempDir(), "ctl")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	commands := make(chan string, 100)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = fmt.Fprint(c, "0001 BIRD ready.\n")
				for s := bufio.NewScanner(c); s.Scan(); {
					commands <- s.Text()
					_, _ = fmt.Fprint(c, "0000 \n")
				}
			}()
		}
	}()
	r.srv.Routing = bird.Daemon{Socket: socket}

	r.want(400, r.do(r.remote, "read-only", "GET", "/v1/routes?neighbor="+url.QueryEscape("fe80::9%x\ndisable all\n"), ""), "not the address")
	r.want(400, r.do(r.remote, "operator", "POST", "/v1/bgp/clear", `{"neighbor":"fe80::9%x\ndisable all\n"}`), "not the address")
	r.want(400, r.do(r.remote, "operator", "POST", "/v1/bgp/clear", `{"instance":"red__static4 #","neighbor":"192.0.2.1"}`), "no routing instance")
	select {
	case s := <-commands:
		t.Errorf("BIRD was told %q", s)
	default:
	}
}
