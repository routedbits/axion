//go:build container

// Package container tests the container image: see "make container-test".
package container

import (
	"cmp"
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

var image = cmp.Or(os.Getenv("AXION_IMAGE"), "axion:latest")

func docker(t *testing.T, args ...string) string {
	t.Helper()
	b, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %v: %v\n%s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

// sharedDir returns a directory that Docker can mount. Its daemon may run
// somewhere else and see the source only, not /tmp, such as in our CI.
func sharedDir(t *testing.T) string {
	t.Helper()
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(here, "tmp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func network(t *testing.T, name, subnet string, more ...string) string {
	t.Helper()
	docker(t, append([]string{"network", "create", "--subnet", subnet, prefix + name}, more...)...)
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
firewall { filter IN { term all { then accept; } } input IN; }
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

// start runs a container until the test ends.
func start(t *testing.T, name, network, address string, args ...string) string {
	t.Helper()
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

// router starts one between two networks.
func router(t *testing.T, conf, left, leftAddress, right, rightAddress string) string {
	t.Helper()
	file := filepath.Join(sharedDir(t), "startup.conf")
	if err := os.WriteFile(file, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	r := start(t, "fw", left, leftAddress, "--sysctl", "net.ipv4.ip_forward=1", "-v", file+":/config/startup.conf:ro", image)
	docker(t, "network", "connect", "--ip", rightAddress, right, r)
	return r
}

// host starts something that is not a router.
func host(t *testing.T, name, network, address string) string {
	t.Helper()
	return start(t, name, network, address, "--entrypoint", "sleep", image, "600")
}

// TestNAT: a network behind the router whose addresses nobody else knows.
func TestNAT(t *testing.T) {
	inside, outside := network(t, "inside", "10.98.5.0/24"), network(t, "outside", "10.98.6.0/24")
	r := router(t, `interfaces { eth0 { family inet { address 10.98.5.10/24; } } eth1 { family inet { address 10.98.6.10/24; } } }
routing-options { static { 10.97.5.0/24 { next-hop 10.98.5.20; } 10.97.6.0/24 { next-hop 10.98.6.20; } } }
nat {
  source { rule LAN { from { out-interface eth1; source-address 10.97.5.0/24; } then masquerade; } }
  destination { rule WEB { from { interface eth1; protocol tcp; destination-port 8080; } then { address 10.97.5.1; port 4000; } } }
}`, inside, "10.98.5.10", outside, "10.98.6.10")
	a, b := host(t, "in", inside, "10.98.5.20"), host(t, "out", outside, "10.98.6.20")
	docker(t, "exec", a, "ip", "addr", "add", "10.97.5.1/32", "dev", "lo")
	docker(t, "exec", a, "ip", "route", "add", "10.97.6.0/24", "via", "10.98.5.10", "src", "10.97.5.1")
	docker(t, "exec", b, "ip", "addr", "add", "10.97.6.1/32", "dev", "lo")
	// Docker drops packets to its own addresses in the wrong network.
	docker(t, "exec", b, "ip", "route", "add", "10.98.6.10/32", "dev", "eth0", "src", "10.97.6.1")
	docker(t, "exec", b, "ip", "route", "add", "unreachable", "10.97.5.0/24") // an answer needs NAT
	eventually(t, r, "show route 10.97.6.1 detail", "10.98.6.20 on eth1")

	docker(t, "exec", "-d", b, "nc", "-lk", "-p", "4000", "-e", "echo", "outside")
	docker(t, "exec", "-d", a, "nc", "-lk", "-p", "4000", "-e", "echo", "inside")
	// Not the router itself, so the rule for its port 8080 does not apply.
	docker(t, "exec", "-d", b, "nc", "-lk", "-p", "8080", "-e", "echo", "not touched")
	time.Sleep(time.Second)
	for _, x := range [][3]string{{a, "10.97.6.1 4000", "outside"}, {b, "10.98.6.10 8080", "inside"}, {a, "10.97.6.1 8080", "not touched"}} {
		out := ""
		for end := time.Now().Add(30 * time.Second); out != x[2] && time.Now().Before(end); time.Sleep(time.Second) {
			b, _ := exec.Command("docker", "exec", x[0], "sh", "-c", "nc -w 5 "+x[1]+" </dev/null").Output()
			out = strings.TrimSpace(string(b))
		}
		if out != x[2] {
			t.Errorf("%s to %s: got %q, want %q", x[0], x[1], out, x[2])
		}
	}
	if got := ping(t, a, "10.97.6.1", 5); got < 4 {
		t.Errorf("%d of 5 packets answered", got)
	}
	list := docker(t, "exec", r, "axion", "show nat translations 10.97.5.1")
	for _, want := range []string{"10.97.6.1:4000", "10.98.6.10:8080", "10.97.5.1:4000", "icmp"} {
		if !strings.Contains(list, want) {
			t.Errorf("no %s in the translations:\n%s", want, list)
		}
	}
	// It counts connections, not packets.
	var rules []struct {
		Name        string `json:"name"`
		Connections int    `json:"connections"`
	}
	if err := json.Unmarshal([]byte(docker(t, "exec", r, "axion", "show nat | display json")), &rules); err != nil {
		t.Fatal(err)
	}
	for _, x := range rules {
		if x.Connections == 0 {
			t.Errorf("rule %s was not used", x.Name)
		}
	}
	if len(rules) != 2 {
		t.Errorf("rules: %+v", rules)
	}
}

// TestForwarding: a router passes on everything that nobody forbids, and the
// limits for its own protection do not apply to that.
func TestForwarding(t *testing.T) {
	left, right := network(t, "left", "10.98.3.0/24"), network(t, "right", "10.98.4.0/24")
	text := `interfaces { eth0 { family inet { address 10.98.3.10/24; } } eth1 { family inet { address 10.98.4.10/24; } } }
routing-options { static { 10.97.1.0/24 { next-hop 10.98.3.20; } 10.97.2.0/24 { next-hop 10.98.4.20; } } }`
	r := router(t, text, left, "10.98.3.10", right, "10.98.4.10")
	a, b := host(t, "a", left, "10.98.3.20"), host(t, "b", right, "10.98.4.20")
	// Docker itself keeps its networks apart, so use addresses it does not know.
	for _, x := range [][4]string{{a, "10.97.1.1", "10.97.2.0/24", "10.98.3.10"}, {b, "10.97.2.1", "10.97.1.0/24", "10.98.4.10"}} {
		docker(t, "exec", x[0], "ip", "addr", "add", x[1]+"/32", "dev", "lo")
		docker(t, "exec", x[0], "ip", "route", "add", x[2], "via", x[3], "src", x[1])
	}
	eventually(t, r, "show route 10.97.2.1 detail", "10.98.4.20 on eth1")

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
		conf := filepath.Join(sharedDir(t), "startup.conf")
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
			"--cap-add", "NET_ADMIN", "--cap-add", "NET_BROADCAST", "-v", conf+":/config/startup.conf:ro", image)
	}
	eventually(t, names[0], "show system", "container image")
	time.Sleep(2 * time.Second)
	for _, n := range names {
		// Without a name, Docker may swap the interfaces when it restarts.
		docker(t, "network", "connect", "--driver-opt", "com.docker.network.endpoint.ifname=eth1", link, n)
	}
	eventually(t, names[0], "show bgp", "Established")
	eventually(t, names[0], "show route 10.2.3.4 detail", "10.99.0.2 on eth1")
	// The management interface is not configured and stays as it was.
	eventually(t, names[0], "show interfaces eth0", "10.98.1.11/24")
	eventually(t, names[0], "show interfaces pluggables", "None.") // and not that they were not read yet
	docker(t, "exec", names[0], "ping", "-c1", "-W5", "10.98.1.12")
	// The default route of Docker is behind those of the router, also after it
	// has set another one for the link.
	if out := docker(t, "exec", names[0], "ip", "route", "show", "default"); !strings.HasPrefix(out, "default") || !strings.Contains(strings.SplitN(out, "\n", 2)[0], "metric 65536") {
		t.Errorf("default route: %q", out)
	}
	docker(t, "exec", names[0], "ping", "-c1", "-W5", "10.255.0.2")
	eventually(t, names[0], "show system commit", "startup configuration")
	eventually(t, names[0], "show system hardware", "of its host")
	eventually(t, names[0], "show system disks", "None.")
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

// TestRights checks what the processes may do.
func TestRights(t *testing.T) {
	conf := filepath.Join(sharedDir(t), "startup.conf")
	if err := os.WriteFile(conf, []byte("system { host-name r1; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := start(t, "rights", network(t, "rights", "10.98.9.0/24"), "10.98.9.10", "-v", conf+":/config/startup.conf:ro", image)
	eventually(t, r, "show system services axion", "User:                  axion")
	eventually(t, r, "show configuration", "host-name r1")
	eventually(t, r, "show system", "Host name:        r1") // Docker does not let us set it
	status := func(name string) (pid, uid, caps string) {
		out := docker(t, "exec", r, "sh", "-c", `for d in /proc/[0-9]*; do tr '\0' ' ' <$d/cmdline | grep -q "`+name+`" && [ "$d" != "/proc/$$" ] && echo "pid ${d#/proc/}" && cat $d/status && break; done; true`)
		for l := range strings.Lines(out) {
			f := strings.Fields(l)
			switch {
			case len(f) > 1 && f[0] == "pid":
				pid = f[1]
			case len(f) > 1 && f[0] == "Uid:":
				uid = strings.Join(f[1:], " ")
			case len(f) > 1 && f[0] == "CapEff:":
				caps = f[1]
			}
		}
		return pid, uid, caps
	}
	pid, uid, caps := status("axion [u]nprivileged")
	n, err := strconv.ParseUint(caps, 16, 64)
	// KILL, NET_BIND_SERVICE, NET_ADMIN, NET_RAW, SYS_TIME, SYSLOG
	if allowed := uint64(1<<5 | 1<<10 | 1<<12 | 1<<13 | 1<<25 | 1<<34); err != nil || pid == "" || strings.HasPrefix(uid, "0") || strings.Contains(uid, " 0") || n&^allowed != 0 || n&(1<<12) == 0 {
		t.Errorf("the daemon has PID %q, users %q, capabilities %q", pid, uid, caps)
	}
	// Huge pages would almost double what a container takes, if the host gives them to all.
	for _, p := range []string{"1", pid} {
		if out := docker(t, "exec", r, "grep", "THP_enabled", "/proc/"+p+"/status"); !strings.HasSuffix(out, "0") {
			t.Errorf("process %s: %s", p, out)
		}
	}
	if out := docker(t, "exec", r, "sh", "-c", "find /config /run/axion ! -user axion ! -name startup.conf"); out != "" {
		t.Errorf("not of the daemon: %s", out)
	}
	if out := docker(t, "exec", r, "stat", "-c", "%U %a", "/run/axion-system/root.sock", "/run/axion/api.sock", "/run/axion-system"); out != "axion 600\naxion 600\nroot 711" {
		t.Errorf("sockets: %s", out)
	}
	// Restarting BIRD, which has another user, and capturing need the rights.
	eventually(t, r, "request system service restart bird", "")
	eventually(t, r, "show log source bird", "Started")
	docker(t, "exec", "-d", r, "ping", "-c", "20", "10.98.9.1")
	// Docker announces the address of a new container by ARP, which may come first.
	if out := docker(t, "exec", r, "axion", "monitor", "traffic", "eth0", "count", "1"); !strings.Contains(out, "IP") && !strings.Contains(out, "ARP") {
		t.Errorf("capture: %s", out)
	}
	docker(t, "exec", r, "axion", "request", "system", "reboot") // ends the container
	for end := time.Now().Add(15 * time.Second); docker(t, "inspect", "-f", "{{.State.Running}}", r) == "true"; time.Sleep(time.Second) {
		if time.Now().After(end) {
			t.Fatal("still running")
		}
	}
	if code := docker(t, "inspect", "-f", "{{.State.ExitCode}}", r); code != "0" {
		t.Errorf("exit code %s", code)
	}
}

// TestSameLinkLocal has two links between two routers, with the same addresses
// on both, and no others.
func TestSameLinkLocal(t *testing.T) {
	first, second := network(t, "ll1", "10.98.11.0/24", "--ipv6", "--subnet", "fd98:11::/64"), network(t, "ll2", "10.98.12.0/24", "--ipv6", "--subnet", "fd98:12::/64")
	var names []string
	for i := 1; i <= 2; i++ {
		conf := filepath.Join(sharedDir(t), "startup.conf")
		text := fmt.Sprintf(`interfaces {
  eth0 { family inet6 { address fe80::%[1]d/64; } }
  eth1 { family inet6 { address fe80::%[1]d/64; } }
  dum0 { family inet { address 10.97.%[1]d.1/32; } }
}
routing-options { router-id 10.97.%[1]d.1; autonomous-system 6500%[1]d; }
policy-options { policy-statement ALL { term all { then accept; } } }
protocols { bgp { group links {
  type external; peer-as 6500%[2]d; import ALL; export ALL;
  family inet { extended-next-hop; }
  neighbor fe80::%[2]d%%eth0 { authentication-key first; }
  neighbor fe80::%[2]d%%eth1 { authentication-key first; }
} } }
`, i, 3-i)
		if err := os.WriteFile(conf, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		// Both from the start: Docker announces its IPv6 address on a link that is plugged in
		// later, and fails if the router has already replaced it.
		names = append(names, start(t, fmt.Sprintf("ll%d", i), first, fmt.Sprintf("10.98.11.1%d", i),
			"--network", "name="+second+",driver-opt=com.docker.network.endpoint.ifname=eth1", "-v", conf+":/config/startup.conf:ro", image))
	}
	eventually(t, names[0], "show bgp neighbor fe80::2%eth0", "Established")
	eventually(t, names[0], "show bgp neighbor fe80::2%eth1", "Established")
	eventually(t, names[0], "show route neighbor fe80::2%eth1", "10.97.2.1/32")
	if out := docker(t, "exec", names[0], "axion", "show bgp neighbor fe80::2"); strings.Count(out, "AS 65002") != 2 {
		t.Errorf("without interface: %s", out)
	}
	if out, err := exec.Command("docker", "exec", names[0], "axion", "clear bgp neighbor fe80::2 soft").CombinedOutput(); err == nil || !strings.Contains(string(out), "fe80::2%eth0, fe80::2%eth1") {
		t.Errorf("clear without interface: %v %s", err, out)
	}
	docker(t, "exec", names[0], "axion", "clear bgp neighbor fe80::2%eth1 soft")
	docker(t, "exec", names[0], "ping", "-c1", "-W5", "-I", "10.97.1.1", "10.97.2.1")
}

// TestNameServer: a configured server goes before the one of Docker.
func TestNameServer(t *testing.T) {
	n := network(t, "dns", "10.98.13.0/24")
	dns := host(t, "dns1", n, "10.98.13.53")
	seen := func() bool { return strings.TrimSpace(docker(t, "exec", dns, "sh", "-c", "wc -c </tmp/query")) != "0" }
	docker(t, "exec", "-d", dns, "sh", "-c", "nc -u -l -p 53 >/tmp/query")
	conf := filepath.Join(sharedDir(t), "startup.conf")
	if err := os.WriteFile(conf, []byte("system { name-server 10.98.13.53; }\nrouting-options { rpki { server a { address cache.example.net; } } }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	start(t, "dns2", n, "10.98.13.10", "-v", conf+":/config/startup.conf:ro", image)
	for range 30 {
		if seen() {
			return
		}
		time.Sleep(time.Second)
	}
	t.Error("the configured name server got no query")
}

// TestMonitoring: logs and metrics arrive at servers, and Prometheus can collect.
func TestMonitoring(t *testing.T) {
	n := network(t, "monitoring", "10.98.14.0/24")
	dir := sharedDir(t)
	build := exec.Command("go", "build", "-o", filepath.Join(dir, "sink"), "./sink")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	sink := host(t, "sink", n, "10.98.14.20")
	docker(t, "cp", filepath.Join(dir, "sink"), sink+":/usr/bin/sink")
	docker(t, "exec", "-d", sink, "sh", "-c", "sink >/tmp/seen 2>&1")
	conf := filepath.Join(dir, "startup.conf")
	if err := os.WriteFile(conf, []byte(`system {
  host-name monitored;
}
telemetry { logging {
    syslog central { address 10.98.14.20; }
    loki grafana { url http://10.98.14.20/loki/api/v1/push; tenant lab; }
}
metrics {
    remote-write mimir { url http://10.98.14.20/api/v1/push; tenant lab; interval 5; }
    scrape { enable; }
} }
`), 0o644); err != nil {
		t.Fatal(err)
	}
	start(t, "monitored", n, "10.98.14.10", "-v", conf+":/config/startup.conf:ro", image)
	seen := ""
	for _, want := range []string{" monitored axion ", "POST /loki/api/v1/push tenant=lab", "POST /api/v1/push tenant=lab encoding=snappy"} {
		for end := time.Now().Add(time.Minute); !strings.Contains(seen, want) && time.Now().Before(end); time.Sleep(time.Second) {
			seen = docker(t, "exec", sink, "cat", "/tmp/seen")
		}
		if !strings.Contains(seen, want) {
			t.Errorf("no %q arrived, but:\n%s", want, seen)
		}
	}
	metrics := docker(t, "exec", sink, "wget", "-q", "-O", "-", "http://10.98.14.10:9100/metrics")
	for _, want := range []string{"axion_", `interface="eth0"`} {
		if !strings.Contains(metrics, want) {
			t.Errorf("no %q in the metrics:\n%.2000s", want, metrics)
		}
	}
}
