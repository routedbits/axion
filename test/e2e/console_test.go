//go:build e2e

package e2e

import (
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/logs"
)

// TestNoSerialPort: without a serial port, no login is started there again and
// again, and the one on the screen works.
func TestNoSerialPort(t *testing.T) {
	const port = "18499"
	disk := drive(installed(t))
	v := boot(t, args(disk, nic(port))...)
	v.configure(management("serial1"))
	v.run("exit")
	v.send("exit\r") // a login that ends is offered again
	v.console()
	r := remote(t, port)
	check(t, r.Load(ctx, "set", "merge", strings.NewReader("set system console serial speed 9600")))
	check(t, r.Commit(ctx, api.CommitRequest{}))
	reboot(t, v, r)

	sock := filepath.Join(t.TempDir(), "qmp")
	boot(t, args(disk, nic(port), []string{"-serial", "none", "-qmp", "unix:" + sock + ",server=on,wait=off"})...)
	c := remote(t, port)
	started := func(tty string) (n int) {
		t.Helper()
		l, err := client.Get[[]logs.Entry](ctx, c, "/v1/logs", url.Values{"match": {"starting pid"}})
		check(t, err)
		for _, e := range l {
			if strings.Contains(e.Message, tty) {
				n++
			}
		}
		return n
	}
	time.Sleep(20 * time.Second)
	if n := started("ttyS0"); n > 1 {
		t.Errorf("%d logins on a serial port that does not exist", n)
	}
	l, err := client.Get[[]logs.Entry](ctx, c, "/v1/logs", url.Values{"match": {"console=ttyS0,9600"}})
	if err != nil || len(l) == 0 {
		t.Errorf("the boot menu does not pass on the configured speed: %v", err)
	}
	q := dialQMP(t, sock)
	q.do("send-key", map[string]any{"keys": []any{map[string]any{"type": "qcode", "data": "ret"}}})
	for end := time.Now().Add(20 * time.Second); started("tty1") == 0; time.Sleep(time.Second) {
		if time.Now().After(end) {
			t.Fatal("the console on the screen does not answer to Enter")
		}
	}
}
