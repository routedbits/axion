package bird

import (
	"bufio"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

// TestValidatePart: if BIRD goes away in the middle of a list, no route has a state. Those
// without one would look as if they had none.
func TestValidatePart(t *testing.T) {
	d := Daemon{Socket: filepath.Join(t.TempDir(), "s")}
	l, err := net.Listen("unix", d.Socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("0001 BIRD ready.\n"))
			for r := bufio.NewReader(c); ; {
				cmd, err := r.ReadString('\n')
				if err != nil || strings.Contains(cmd, "2001:db8:dead::") {
					break
				}
				_, _ = c.Write([]byte("0023 (enum 35)1\n"))
			}
			_ = c.Close()
		}
	}()
	list := func(last string) []*Route {
		return []*Route{{Prefix: "192.0.2.0/24", Protocol: fromBGP, origin: "1"}, {Prefix: "10.0.0.0/8", Protocol: "static"}, {Prefix: last, Protocol: fromBGP, origin: "1"}}
	}
	for last, want := range map[string]string{"2001:db8::/32": "valid", "2001:db8:dead::/48": ""} {
		routes := list(last)
		d.validate(t.Context(), "", routes)
		if routes[0].RPKI != want || routes[1].RPKI != "" || routes[2].RPKI != want {
			t.Errorf("%s: %q, %q, %q", last, routes[0].RPKI, routes[1].RPKI, routes[2].RPKI)
		}
	}
}
