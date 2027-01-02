//go:build e2e

// Package e2e tests the built images in virtual machines: see "make e2e".
package e2e

import (
	"cmp"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/logs"
)

const (
	token    = "axt_e2e"
	password = "correct horse"
	patience = 120 * time.Second // without KVM everything is slow
)

// out is where the images are, for "make image-vm" "../../out/vm/".
var out = cmp.Or(os.Getenv("AXION_OUT"), "../../out/")

// vm is a virtual machine that is controlled through its serial console.
type vm struct {
	t    *testing.T
	cmd  *exec.Cmd
	in   io.WriteCloser
	done chan struct{}

	mu   sync.Mutex
	log  strings.Builder
	seen int // how much of log was matched
}

func boot(t *testing.T, args ...string) *vm {
	t.Helper()
	if !slices.Contains(args, "-serial") {
		args = append([]string{"-serial", "stdio"}, args...)
	}
	args = append([]string{"-m", "256", "-display", "none", "-monitor", "none", "-no-reboot"}, args...)
	if _, err := os.Stat("/dev/kvm"); err == nil {
		args = append(args, "-enable-kvm", "-cpu", "host")
	} else {
		args = append(args, "-cpu", "max")
	}
	v := &vm{t: t, cmd: exec.Command("qemu-system-x86_64", args...), done: make(chan struct{})}
	v.cmd.Stderr = os.Stderr
	var err error
	if v.in, err = v.cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	stdout, err := v.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := v.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := stdout.Read(buf)
			v.mu.Lock()
			v.log.Write(buf[:n])
			v.mu.Unlock()
			if err != nil {
				_ = v.cmd.Wait()
				close(v.done)
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = v.cmd.Process.Kill()
		<-v.done
		if t.Failed() {
			t.Logf("console of %v:\n%s", args, v.log.String())
		}
	})
	return v
}

// expect waits for a pattern in the output that was not matched before.
func (v *vm) expect(pattern string) string {
	v.t.Helper()
	return v.expectWithin(patience, pattern)
}

func (v *vm) expectWithin(longest time.Duration, pattern string) string {
	v.t.Helper()
	re := regexp.MustCompile(pattern)
	for end := time.Now().Add(longest); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		v.mu.Lock()
		rest := v.log.String()[v.seen:]
		loc := re.FindStringIndex(rest)
		if loc != nil {
			v.seen += loc[1]
		}
		v.mu.Unlock()
		if loc != nil {
			return rest[loc[0]:loc[1]]
		}
		select {
		case <-v.done:
			v.t.Fatalf("machine stopped while waiting for %q", pattern)
		default:
		}
	}
	v.t.Fatalf("no %q on the console", pattern)
	return ""
}

// shown fails unless the console has had a text at any time.
func (v *vm) shown(pattern string) {
	v.t.Helper()
	v.mu.Lock()
	defer v.mu.Unlock()
	if !regexp.MustCompile(pattern).MatchString(v.log.String()) {
		v.t.Errorf("no %q on the console", pattern)
	}
}

func (v *vm) send(s string) {
	v.t.Helper()
	if _, err := io.WriteString(v.in, s); err != nil {
		v.t.Fatal(err)
	}
}

// run executes console commands, waiting for the prompt after each.
func (v *vm) run(lines ...string) {
	v.t.Helper()
	for _, l := range lines {
		v.send(l + "\r")
		v.expect(`@[a-z0-9]+[>#] `)
	}
}

func (v *vm) console() {
	v.t.Helper()
	v.expect("Press.* Enter|press Enter")
	v.send("\r")
	v.expect(`root@[a-z0-9]+> |login: `)
}

// configure loads a first configuration through the console.
func (v *vm) configure(text string) {
	v.t.Helper()
	v.console()
	v.run("configure")
	v.send("load replace\r")
	v.expect("to end input")
	v.send(strings.ReplaceAll(text, "\n", "\r") + "\r\x04")
	v.expect("load complete")
	v.expect("# ")
	v.send("commit\r")
	v.expect("commit complete")
}

func (v *vm) wait() {
	v.t.Helper()
	select {
	case <-v.done:
	case <-time.After(patience):
		v.t.Fatal("machine did not stop")
	}
}

// management is the configuration that makes a VM reachable for the test.
func management(host string) string {
	return `system { host-name ` + host + `;
login { user admin { class super-user; authentication { plain-text-password "` + password + `"; } } }
services { api { enable; token e2e { class super-user; hash ` + auth.HashToken(token) + `; } } } }
interfaces { eth0 { family inet { address 10.0.2.15/24; } } }
`
}

// nic returns the arguments for eth0 with the API forwarded to a local port.
func nic(port string) []string {
	return []string{"-nic", "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:" + port + "-10.0.2.15:8443"}
}

// remote connects to the API, trusting whatever certificate it has.
func remote(t *testing.T, port string) *client.Client {
	t.Helper()
	addr := "127.0.0.1:" + port
	var last error
	for end := time.Now().Add(patience); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := client.Get[string](ctx, client.Remote(addr, ""), "/v1/session", nil)
		cancel()
		if err == nil {
			continue
		}
		last = err
		if m := regexp.MustCompile("fingerprint ([0-9a-f]{64})").FindStringSubmatch(err.Error()); m != nil {
			c := client.Remote(addr, m[1])
			c.SetToken(token)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, err := client.Get[api.Session](ctx, c, "/v1/session", nil)
			cancel()
			if err == nil {
				t.Cleanup(func() { showLog(t, c) })
				return c
			}
		}
	}
	t.Fatalf("API of %s is not reachable: %v", addr, last)
	return nil
}

// showLog prints the log of a machine after a failure. If its daemon has crashed,
// the next one tells why.
func showLog(t *testing.T, c *client.Client) {
	if !t.Failed() {
		return
	}
	var err error
	for range 6 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		var l []logs.Entry
		l, err = client.Get[[]logs.Entry](ctx, c, "/v1/logs", nil)
		cancel()
		if err == nil {
			for _, e := range l[max(0, len(l)-80):] {
				t.Logf("%s %s %s: %s", e.Time.Format(time.TimeOnly), e.Level, e.Source, e.Message)
			}
			return
		}
		time.Sleep(5 * time.Second)
	}
	t.Logf("no log: %v", err)
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func command(t *testing.T, name string, args ...string) {
	t.Helper()
	if b, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, b)
	}
}

func blankDisk(t *testing.T) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "disk.qcow2")
	command(t, "qemu-img", "create", "-q", "-f", "qcow2", f, "1G")
	return f
}

// installed returns a disk with the released disk image.
func installed(t *testing.T) string {
	t.Helper()
	return overlay(t, out+"axion.qcow2")
}

// overlay returns a disk that starts with the content of an image.
func overlay(t *testing.T, image string) string {
	t.Helper()
	base, err := filepath.Abs(image)
	check(t, err)
	f := filepath.Join(t.TempDir(), "disk.qcow2")
	command(t, "qemu-img", "create", "-q", "-f", "qcow2", "-b", base, "-F", "qcow2", f, "1G")
	return f
}

func drive(f string) []string { return []string{"-drive", "if=virtio,format=qcow2,file=" + f} }

func args(parts ...[]string) (all []string) {
	for _, p := range parts {
		all = append(all, p...)
	}
	return all
}
