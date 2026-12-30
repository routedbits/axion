//go:build container

// Package container tests the container image: see "make container-test".
package container

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const prefix = "axion-test-"

func docker(t *testing.T, args ...string) string {
	t.Helper()
	b, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %v: %v\n%s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

func network(t *testing.T, name, subnet string) string {
	t.Helper()
	docker(t, "network", "create", "--subnet", subnet, prefix+name)
	t.Cleanup(func() { _ = exec.Command("docker", "network", "rm", prefix+name).Run() })
	return prefix + name
}

// eventually waits until a command in a container prints the wanted text.
func eventually(t *testing.T, name, command, want string) string {
	t.Helper()
	out := ""
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(time.Second) {
		b, _ := exec.Command("docker", append([]string{"exec", name, "axion"}, strings.Fields(command)...)...).CombinedOutput()
		if out = string(b); strings.Contains(out, want) {
			return out
		}
	}
	t.Fatalf("%s: no %q in the output of %q:\n%s", name, want, command, out)
	return ""
}

const startup = `
system { host-name r%[1]d; }
interfaces { eth1 { family inet { address 10.99.0.%[1]d/24; } } dum0 { family inet { address 10.255.0.%[1]d/32; } } }
routing-options { router-id 10.255.0.%[1]d; autonomous-system 6500%[1]d; static { 10.%[1]d.0.0/16 { discard; } } }
policy-options { policy-statement ALL { term all { then accept; } } }
protocols { bgp { group lab { type external; peer-as 6500%[2]d; import ALL; export ALL; neighbor 10.99.0.%[2]d; } } }
firewall { filter IN { term all { then { count; accept; } } } input IN; }
`

// TestLab does what containerlab does: start the nodes with a management
// network, and plug in the links afterwards.
func TestLab(t *testing.T) {
	management := network(t, "management", "10.98.1.0/24")
	link := network(t, "link", "10.98.2.0/24")
	var names []string
	for i := 1; i <= 2; i++ {
		conf := filepath.Join(t.TempDir(), "startup.conf")
		if err := os.WriteFile(conf, []byte(fmt.Sprintf(startup, i, 3-i)), 0o644); err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("%sr%d", prefix, i)
		names = append(names, name)
		t.Cleanup(func() {
			if t.Failed() {
				b, _ := exec.Command("docker", "logs", name).CombinedOutput()
				t.Logf("%s:\n%s", name, b)
			}
			_ = exec.Command("docker", "rm", "-fv", name).Run()
		})
		docker(t, "run", "-d", "--name", name, "--network", management, "--ip", fmt.Sprintf("10.98.1.1%d", i),
			"--cap-add", "NET_ADMIN", "--cap-add", "NET_BROADCAST", "-v", conf+":/config/startup.conf:ro", "axion:latest")
	}
	eventually(t, names[0], "show system", "container image")
	time.Sleep(2 * time.Second)
	for _, n := range names {
		docker(t, "network", "connect", link, n)
	}
	eventually(t, names[0], "show bgp", "Established")
	eventually(t, names[0], "show route 10.2.3.4", "10.99.0.2 on eth1")
	// The management interface is not configured and stays as it was.
	eventually(t, names[0], "show interfaces eth0", "10.98.1.11/24")
	docker(t, "exec", names[0], "ping", "-c1", "-W5", "10.98.1.12")
	docker(t, "exec", names[0], "ping", "-c1", "-W5", "10.255.0.2")
	eventually(t, names[0], "show system commit", "startup configuration")
	eventually(t, names[0], "show system disks", "Disk")
	if out, err := exec.Command("docker", "exec", names[0], "axion", "request system install sda").CombinedOutput(); err == nil || !strings.Contains(string(out), "not possible in a container") {
		t.Errorf("install: %v %s", err, out)
	}

	begin := time.Now()
	docker(t, "stop", names[1])
	if d := time.Since(begin); d > 8*time.Second {
		t.Errorf("stopping took %v", d)
	}
	docker(t, "start", names[1])
	eventually(t, names[1], "show bgp", "Established")
}
