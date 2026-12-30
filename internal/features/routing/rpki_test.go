package routing

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/jvoss/axion/internal/bird"
	"github.com/jvoss/axion/test/rtr"
)

// TestRealCaches connects to caches that know different versions of RTR. Many
// hang up when a router begins with a newer one.
func TestRealCaches(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	conf := "routing-options { rpki {\n"
	for v := range byte(3) {
		a := rtr.Serve(t, v, []rtr.Origin{{Prefix: "192.0.2.0/24", Max: 24, AS: 65001}})
		conf += fmt.Sprintf("server v%d { address 127.0.0.1; port %d; version %d; refresh-time 100; expire-time 700; }\n", v, a.Port(), min(v, 1))
	}
	dir := t.TempDir()
	d := bird.Daemon{Socket: filepath.Join(dir, "ctl"), Config: filepath.Join(dir, "bird.conf")}
	ctx := context.Background()
	_ = d.Configure(ctx, Render(parse(t, conf+"} }"))) // only writes the file
	cmd := exec.Command("bird", "-f", "-c", d.Config, "-s", d.Socket, "-P", filepath.Join(dir, "pid"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	var l []*bird.Connection
	for range 50 {
		l, _ = d.Connections(ctx)
		up := 0
		for _, c := range l {
			if c.Up && c.RPKI.IPv4 == 1 {
				up++
			}
		}
		if up == 3 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(l) != 3 {
		t.Fatalf("%d connections", len(l))
	}
	for _, c := range l {
		if !c.Up || c.RPKI.IPv4 != 1 {
			t.Errorf("%s: %s %+v", c.Name, c.State, c.RPKI)
		}
		// Those of the configuration count, not those of the server.
		if c.RPKI.RefreshInterval != 100 || c.RPKI.ExpireInterval != 700 {
			t.Errorf("%s: timers %+v", c.Name, c.RPKI)
		}
	}
}
