//go:build topology

// Package topology connects several routers in containers and tests what they do
// together: see "make topology-test".
package topology

import (
	"cmp"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	prefix   = "axion-topology-"
	patience = 150 * time.Second
)

var image = cmp.Or(os.Getenv("AXION_IMAGE"), "axion:latest")

func docker(t *testing.T, args ...string) string {
	t.Helper()
	b, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %v: %v\n%s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

// link connects interfaces, such as "r1:eth1" and "r2:eth1", and more like a switch.
type link []string

// network is what a test works with.
type network struct{ t *testing.T }

// host is what plays a computer instead of a router: nothing but a kernel that listens to
// router advertisements.
const host = "host"

// start runs a router for each configuration, named by the key, with all links in
// place. Everything is removed when the test ends.
func start(t *testing.T, routers map[string]string, links ...link) network {
	t.Helper()
	interfaces := map[string][]string{} // arguments for Docker
	for i, l := range links {
		// Docker insists on addresses. The routers replace them with their own.
		n, id := network{t}.link(l), strconv.Itoa(i+1)
		t.Cleanup(func() { _ = exec.Command("docker", "network", "rm", n).Run() })
		docker(t, "network", "create", "--subnet", "10.98."+strconv.Itoa(100+i)+".0/24", "--ipv6", "--subnet", "fd98:100:"+id+"::/64", n)
		for _, end := range l {
			router, name, _ := strings.Cut(end, ":")
			options := "name=" + n + ",driver-opt=com.docker.network.endpoint.ifname=" + name
			if routers[router] == host { // it cannot be written later
				options += ",driver-opt=com.docker.network.endpoint.sysctls=net.ipv6.conf.IFNAME.accept_ra=2"
			}
			interfaces[router] = append(interfaces[router], "--network", options)
		}
	}
	for r, conf := range routers {
		name := prefix + r
		t.Cleanup(func() {
			if t.Failed() {
				b, _ := exec.Command("docker", "logs", name).CombinedOutput()
				t.Logf("%s:\n%s", name, b)
			}
			_ = exec.Command("docker", "rm", "-fv", name).Run()
		})
		command := []string{image}
		if conf == host {
			command = []string{"--entrypoint", "sleep", image, "infinity"}
		}
		docker(t, slices.Concat([]string{"create", "--name", name, "--cap-add", "NET_ADMIN", "--cap-add", "NET_BROADCAST",
			"--cap-add", "BPF", // for NAT64
			"--sysctl", "net.ipv4.ip_forward=1", "--sysctl", "net.ipv6.conf.all.forwarding=1",
			"--sysctl", "net.ipv4.udp_l3mdev_accept=1",
			// Ports decide as well about the way through several links.
			"--sysctl", "net.ipv4.fib_multipath_hash_policy=1", "--sysctl", "net.ipv6.fib_multipath_hash_policy=1"}, interfaces[r], command)...)
		// Copied and not mounted: the Docker daemon may run somewhere else.
		file := filepath.Join(t.TempDir(), "startup.conf")
		if err := os.WriteFile(file, []byte(conf), 0o644); err != nil {
			t.Fatal(err)
		}
		docker(t, "cp", file, name+":/config/startup.conf")
	}
	for r := range routers {
		docker(t, "start", prefix+r)
	}
	return network{t}
}

func (network) link(l link) string {
	return prefix + strings.ReplaceAll(strings.Join(l, "-"), ":", "-")
}

// silence makes a router drop everything, as if it had died: its neighbors hear
// nothing, and their interfaces stay up. Stopping its processes would not be
// enough, because the kernel goes on forwarding.
func (n network) silence(router string) {
	n.t.Helper()
	docker(n.t, "exec", prefix+router, "nft", `table inet silence {
  chain in { type filter hook prerouting priority -500; policy drop; }
  chain out { type filter hook output priority -500; policy drop; }
}`)
}

// revive ends the silence.
func (n network) revive(router string) {
	n.t.Helper()
	docker(n.t, "exec", prefix+router, "nft", "delete table inet silence")
}

// cut removes a link.
func (n network) cut(l link) {
	n.t.Helper()
	for _, end := range l {
		router, _, _ := strings.Cut(end, ":")
		docker(n.t, "network", "disconnect", n.link(l), prefix+router)
	}
}

// run executes a command of the router.
func (n network) run(router, command string) string {
	b, _ := exec.Command("docker", append([]string{"exec", prefix + router, "axion"}, strings.Fields(command)...)...).CombinedOutput()
	return string(b)
}

// configure changes the configuration of a router.
func (n network) configure(router string, commands ...string) {
	n.t.Helper()
	c := exec.Command("docker", "exec", "-i", prefix+router, "axion")
	c.Stdin = strings.NewReader("configure\n" + strings.Join(commands, "\n") + "\ncommit\n")
	if out, err := c.CombinedOutput(); err != nil {
		n.t.Fatalf("%s: %v\n%s", router, err, out)
	}
}

// until waits for something to become true, and returns how long it took.
func (n network) until(what string, f func() (ok bool, seen string)) time.Duration {
	n.t.Helper()
	begin, seen := time.Now(), ""
	for time.Since(begin) < patience {
		ok, s := f()
		if ok {
			return time.Since(begin)
		}
		seen = s
		time.Sleep(200 * time.Millisecond)
	}
	n.t.Fatalf("not within %v: %s\n%s", patience, what, seen)
	return 0
}

// shows waits until the output of a command has all of the texts.
func (n network) shows(router, command string, want ...string) {
	n.t.Helper()
	n.until(router+": "+command+" shows "+strings.Join(want, ", "), func() (bool, string) {
		out := n.run(router, command)
		return !slices.ContainsFunc(want, func(w string) bool { return !strings.Contains(out, w) }), out
	})
}

// established waits until a router has that many sessions, and all are up.
func (n network) established(router string, sessions int) {
	n.t.Helper()
	n.until(router+" has all of its sessions", func() (bool, string) {
		out := n.run(router, "show bgp")
		return strings.Count(out, "Established") == sessions, out
	})
}

// reaches waits until a packet from an address of a router is answered, and
// returns how long that took.
func (n network) reaches(router, from, to string) time.Duration {
	n.t.Helper()
	return n.until(router+" reaches "+to+" from "+from, func() (bool, string) {
		b, err := exec.Command("docker", "exec", prefix+router, "ping", "-c", "1", "-W", "1", "-I", from, to).CombinedOutput()
		return err == nil, string(b)
	})
}
