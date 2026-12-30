//go:build e2e

package e2e

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/guest"
	"github.com/routedbits/axion/internal/logs"
)

// hypervisor is one of the sockets on which QEMU speaks JSON.
type hypervisor struct {
	t *testing.T
	c net.Conn
	r *bufio.Reader
}

func connect(t *testing.T, socket string) *hypervisor {
	t.Helper()
	c, err := net.Dial("unix", socket)
	check(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return &hypervisor{t, c, bufio.NewReader(c)}
}

func (h *hypervisor) send(request string) {
	h.t.Helper()
	_, err := h.c.Write([]byte(request + "\n"))
	check(h.t, err)
}

// ask returns the next answer that contains a text.
func (h *hypervisor) ask(request, want string) string {
	h.t.Helper()
	h.send(request)
	_ = h.c.SetReadDeadline(time.Now().Add(20 * time.Second))
	for {
		l, err := h.r.ReadString('\n')
		if err != nil {
			h.t.Fatalf("%s: no answer with %q: %v", request, want, err)
		}
		if strings.Contains(l, want) {
			return l
		}
	}
}

// TestGuest is what Proxmox and others do with a virtual machine.
func TestGuest(t *testing.T) {
	const port = "18497"
	dir := t.TempDir()
	agent, control := filepath.Join(dir, "agent"), filepath.Join(dir, "control")
	disk := drive(installed(t))
	start := func(extra ...string) *vm {
		return boot(t, args(disk, nic(port), []string{"-qmp", "unix:" + control + ",server=on,wait=off"}, extra)...)
	}
	withAgent := []string{"-chardev", "socket,path=" + agent + ",server=on,wait=off,id=ga", "-device", "virtio-serial-pci", "-device", "virtserialport,chardev=ga,name=org.qemu.guest_agent.0"}
	v := start(withAgent...)
	v.configure(management("guest1"))
	c := remote(t, port)

	h := connect(t, agent)
	h.ask("\xff"+`{"execute":"guest-sync-delimited","arguments":{"id":42}}`, "\xff"+`{"return":42}`)
	h.ask(`{"execute":"guest-get-host-name"}`, "guest1")
	if l := h.ask(`{"execute":"guest-network-get-interfaces"}`, "return"); !strings.Contains(l, "10.0.2.15") {
		t.Errorf("interfaces: %s", l)
	}
	h.ask(`{"execute":"guest-exec","arguments":{"path":"/bin/sh"}}`, "CommandNotFound")

	// While the disk is frozen, a commit has to wait. It ends by itself.
	h.ask(`{"execute":"guest-fsfreeze-freeze"}`, `{"return":1}`)
	begin := time.Now()
	check(t, c.Load(ctx, "text", "merge", strings.NewReader("interfaces { dum1; }")))
	check(t, c.Commit(ctx, api.CommitRequest{}))
	if d := time.Since(begin); d < 3*time.Second || d > 2*guest.FreezeLimit {
		t.Errorf("a commit on a frozen disk took %v", d)
	} else {
		t.Logf("a commit on a frozen disk took %v", d)
	}
	h.ask(`{"execute":"guest-fsfreeze-status"}`, "thawed")
	h.ask(`{"execute":"guest-fsfreeze-thaw"}`, `{"return":0}`)
	h.ask(`{"execute":"guest-fsfreeze-freeze"}`, `{"return":1}`)
	h.ask(`{"execute":"guest-fsfreeze-thaw"}`, `{"return":1}`)

	s, err := client.Get[guest.Status](ctx, c, "/v1/system/guest-agent", nil)
	if b, _ := json.Marshal(s); err != nil || !s.Virtual || !s.Offered || !s.Enabled || s.Problem != "" {
		t.Errorf("%s, %v", b, err)
	} else {
		t.Logf("%s", b)
	}
	if l, err := client.Get[[]logs.Entry](ctx, c, "/v1/logs", url.Values{"match": {"ending a service"}}); err != nil || len(l) > 0 {
		t.Errorf("the freeze looked like a failure: %+v, %v", l, err)
	}

	check(t, c.Load(ctx, "text", "merge", strings.NewReader("system { guest-agent { no-shutdown; } }")))
	check(t, c.Commit(ctx, api.CommitRequest{}))
	h.ask(`{"execute":"guest-shutdown"}`, "CommandNotFound")
	check(t, c.Load(ctx, "text", "replace", strings.NewReader(management("guest2"))))
	check(t, c.Commit(ctx, api.CommitRequest{}))
	// Turned off while frozen, it must not wait for the disk.
	h.ask(`{"execute":"guest-fsfreeze-freeze"}`, `{"return":1}`)
	h.send(`{"execute":"guest-shutdown","arguments":{"mode":"powerdown"}}`)
	v.wait()

	// Without the agent there is still the power button.
	v = start()
	c = remote(t, port)
	if i, err := client.Get[api.Info](ctx, c, "/v1/system", nil); err != nil || i.Hostname != "guest2" {
		t.Errorf("the last commit is lost: %+v, %v", i, err)
	}
	if s, err := client.Get[guest.Status](ctx, c, "/v1/system/guest-agent", nil); err != nil || s.Offered || s.Problem != "" {
		t.Errorf("without a channel: %+v, %v", s, err)
	}
	q := connect(t, control)
	q.ask(`{"execute":"qmp_capabilities"}`, "return")
	q.ask(fmt.Sprintf(`{"execute":%q}`, "system_powerdown"), "return")
	v.wait()
}
