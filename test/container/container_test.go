//go:build container

// Package container tests the container image: see "make container-test".
package container

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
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
	// Without privileges, neighbors only find out about a new MAC address when
	// theirs times out.
	for end := time.Now().Add(150 * time.Second); time.Now().Before(end); time.Sleep(time.Second) {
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

// ping returns how many of n packets were answered.
func ping(t *testing.T, from, to string, n int) int {
	t.Helper()
	b, _ := exec.Command("docker", "exec", from, "ping", "-c", strconv.Itoa(n), "-i", "0.001", "-W", "3", to).CombinedOutput()
	received := 0
	if _, after, ok := strings.Cut(string(b), "transmitted, "); ok {
		_, _ = fmt.Sscan(after, &received)
	} else {
		t.Errorf("ping %s: %s", to, b)
	}
	return received
}

// TestForwarding: a router passes on everything that nobody forbids, and the
// limits for its own protection do not apply to that.
func TestForwarding(t *testing.T) {
	left, right := network(t, "left", "10.98.3.0/24"), network(t, "right", "10.98.4.0/24")
	run := func(name, network, address string, args ...string) string {
		name = prefix + name
		t.Cleanup(func() {
			if t.Failed() {
				b, _ := exec.Command("docker", "logs", name).CombinedOutput()
				t.Logf("%s:\n%s", name, b)
			}
			_ = exec.Command("docker", "rm", "-fv", name).Run()
		})
		docker(t, append([]string{"run", "-d", "--name", name, "--network", network, "--ip", address,
			"--cap-add", "NET_ADMIN", "--cap-add", "NET_BROADCAST"}, args...)...)
		return name
	}
	conf := filepath.Join(t.TempDir(), "startup.conf")
	text := `interfaces { eth0 { family inet { address 10.98.3.10/24; } } eth1 { family inet { address 10.98.4.10/24; } } }
routing-options { static { 10.97.1.0/24 { next-hop 10.98.3.20; } 10.97.2.0/24 { next-hop 10.98.4.20; } } }`
	if err := os.WriteFile(conf, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	r := run("fw", left, "10.98.3.10", "--sysctl", "net.ipv4.ip_forward=1", "-v", conf+":/config/startup.conf:ro", "axion:latest")
	docker(t, "network", "connect", "--ip", "10.98.4.10", right, r)
	a := run("a", left, "10.98.3.20", "--entrypoint", "sleep", "axion:latest", "600")
	b := run("b", right, "10.98.4.20", "--entrypoint", "sleep", "axion:latest", "600")
	// Docker itself keeps its networks apart, so use addresses it does not know.
	for _, x := range [][4]string{{a, "10.97.1.1", "10.97.2.0/24", "10.98.3.10"}, {b, "10.97.2.1", "10.97.1.0/24", "10.98.4.10"}} {
		docker(t, "exec", x[0], "ip", "addr", "add", x[1]+"/32", "dev", "lo")
		docker(t, "exec", x[0], "ip", "route", "add", x[2], "via", x[3], "src", x[1])
	}
	eventually(t, r, "show route 10.97.2.1", "10.98.4.20 on eth1")

	const n = 2000 // much more than the 200 per second for the router itself
	forwarded := func() uint64 {
		var l []struct {
			Name string `json:"name"`
			Tx   uint64 `json:"tx_packets"`
		}
		if err := json.Unmarshal([]byte(docker(t, "exec", r, "axion", "show interfaces | display json")), &l); err != nil {
			t.Fatal(err)
		}
		for _, i := range l {
			if i.Name == "eth1" {
				return i.Tx
			}
		}
		return 0
	}
	for range 30 { // the links of Docker lose packets at first
		if ping(t, a, "10.97.2.1", 20) == 20 {
			break
		}
	}
	before := forwarded()
	answered := ping(t, a, "10.97.2.1", n)
	if got := forwarded() - before; got < n || answered < n*99/100 {
		t.Errorf("%d of %d packets were forwarded, %d answered", got, n, answered)
	}
	docker(t, "exec", "-d", b, "nc", "-l", "-p", "4000", "-e", "echo", "hello")
	time.Sleep(time.Second)
	if out := docker(t, "exec", a, "sh", "-c", "nc -w 5 10.97.2.1 4000 </dev/null"); out != "hello" {
		t.Errorf("TCP through the router: %q", out)
	}
	if got := ping(t, a, "10.98.3.10", n); got > n/2 {
		t.Errorf("the router answered %d of %d packets, its protection is off", got, n)
	}
	// Only a rule stops traffic.
	script := exec.Command("docker", "exec", "-i", r, "axion")
	script.Stdin = strings.NewReader(`configure
set firewall forward F
edit firewall filter F
set default-action accept
set term icmp from protocol icmp
set term icmp then discard
top
commit
`)
	if out, err := script.CombinedOutput(); err != nil || !strings.Contains(string(out), "commit complete") {
		t.Fatalf("%v: %s", err, out)
	}
	if got := ping(t, a, "10.97.2.1", 5); got != 0 {
		t.Errorf("%d packets in spite of the filter", got)
	}
}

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
		docker(t, "run", "-d", "--name", name,
			"--network", fmt.Sprintf("name=%s,ip=10.98.1.1%d,driver-opt=com.docker.network.endpoint.ifname=eth0", management, i),
			"--cap-add", "NET_ADMIN", "--cap-add", "NET_BROADCAST", "-v", conf+":/config/startup.conf:ro", "axion:latest")
	}
	eventually(t, names[0], "show system", "container image")
	time.Sleep(2 * time.Second)
	for _, n := range names {
		// Without a name, Docker may swap the interfaces when it restarts.
		docker(t, "network", "connect", "--driver-opt", "com.docker.network.endpoint.ifname=eth1", link, n)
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
	for range 5 {
		docker(t, "restart", names[1])
		eventually(t, names[1], "show bgp", "Established")
	}
}
