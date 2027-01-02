//go:build lab

// Package lab runs the commands of docs/containerlab.md with containerlab: see "make lab-test".
// It needs containerlab and sudo without a password.
package lab

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var image = cmp.Or(os.Getenv("AXION_IMAGE"), "axion:latest")

// page is the manual, as what a reader copies from it.
type page struct {
	t    *testing.T
	text string
	dir  string // where the reader is
}

// block returns a block of commands of a section, counted from 0. Blocks that begin with a
// prompt are output.
func (p page) block(section string, n int) string {
	p.t.Helper()
	_, text, ok := strings.Cut(p.text, "# "+section+"\n")
	if !ok {
		p.t.Fatalf("the page has no section %q", section)
	}
	if next := regexp.MustCompile(`(?m)^##+ `).FindStringIndex(text); next != nil {
		text = text[:next[0]]
	}
	for _, m := range regexp.MustCompile("(?s)```(?:sh)?\n(.*?)```").FindAllStringSubmatch(text, -1) {
		if strings.HasPrefix(m[1], "root@") {
			continue
		}
		if n == 0 {
			return m[1]
		}
		n--
	}
	p.t.Fatalf("the section %q has fewer blocks", section)
	return ""
}

// Far more than any command needs. A deployment may download an image.
const (
	patience       = time.Minute
	deployPatience = 4 * time.Minute
)

// run executes a program that gets no input, or the given one. Nothing waits without an end.
func run(limit time.Duration, dir, input, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.Dir = dir
	if input != "" {
		c.Stdin = strings.NewReader(input)
	}
	c.WaitDelay = time.Second // what it has started may live on, and keep the output open
	out, err := c.CombinedOutput()
	if ctx.Err() != nil {
		err = fmt.Errorf("no end within %v", limit)
	}
	return string(out), err
}

// shell runs commands on the host. There is no terminal and no input, so a login ends at once.
func (p page) shell(commands string) string {
	p.t.Helper()
	limit := patience
	if strings.Contains(commands, "containerlab deploy") {
		limit = deployPatience
	}
	commands = strings.ReplaceAll(commands, "sudo containerlab", "sudo AXION_IMAGE="+image+" containerlab")
	// Without "-i" as well: if the input is empty, Docker sometimes does not tell the program in
	// the container that it has ended, and that waits forever.
	commands = strings.ReplaceAll(commands, "docker exec -it", "docker exec")
	out, err := run(limit, p.dir, "", "bash", "-euo", "pipefail", "-c", commands)
	if err != nil {
		p.t.Fatalf("%s: %v\n%s", commands, err, out)
	}
	return out
}

// router types commands into the command line of a router.
func (p page) router(name, commands string) string {
	p.t.Helper()
	// The last one ends it even if the end of the input gets lost, see above.
	out, err := run(patience, "", commands+"\nexit\n", "docker", "exec", "-i", "clab-"+name, "axion")
	if err != nil || strings.Contains(out, "error:") {
		p.t.Fatalf("%s: %s: %v\n%s", name, commands, err, out)
	}
	return out
}

// shows waits until a command of a router prints a text a number of times.
func (p page) shows(name, command, want string, times int) {
	p.t.Helper()
	out, err := "", error(nil)
	for end := time.Now().Add(3 * time.Minute); time.Now().Before(end); time.Sleep(time.Second) {
		out, err = run(patience, "", "", "docker", "exec", "clab-"+name, "axion", command)
		if strings.Count(out, want) >= times {
			return
		}
	}
	p.t.Fatalf("%s: %s does not show %q %d times: %v\n%s", name, command, want, times, err, out)
}

// TestPage follows the page from the download to the removal of the labs.
func TestPage(t *testing.T) {
	text, err := os.ReadFile("../../docs/containerlab.md")
	if err != nil {
		t.Fatal(err)
	}
	p := page{t, string(text), t.TempDir()}
	p.shell(p.block("Deploy the lab", 0))
	// The download is from the main branch. What is tested are the files of this one.
	p.dir = filepath.Join(p.dir, "containerlab")
	if err := os.RemoveAll(p.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(p.dir, os.DirFS("../../examples/containerlab")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			for _, r := range []string{"axion-r1", "axion-r2", "axion-r3", "frr-edge1", "frr-provider"} {
				out, err := run(patience, "", "", "bash", "-c", "docker top clab-"+r+"; docker logs --tail 50 clab-"+r)
				t.Logf("%s: %v\n%s", r, err, out)
			}
		}
		p.shell(p.block("Restart and remove a lab", 0))
	})
	p.shell(p.block("Deploy the lab", 1))
	p.shell(p.block("Deploy the lab", 2))
	p.shows("axion-r1", "show bgp", "Established", 4)

	const route, throughA, throughB = "show route 203.0.113.1", "* 203.0.113.0/24  BGP       198.51.100.5", "* 203.0.113.0/24  BGP       203.0.113.5 "
	p.shows("axion-r1", route, throughA, 1)
	if out := p.router("axion-r1", p.block("1. Find the best path", 0)); !regexp.MustCompile(`(?m)^ *\d+  203\.0\.113\.1 `).MatchString(out) ||
		!regexp.MustCompile(`(?m)^ *\d+  2001:db8:3::1 `).MatchString(out) {
		t.Errorf("traceroute does not reach the destination:\n%s", out)
	}
	// The examples keep other machines away from the management network, but not the host.
	p.shell("ping -c 1 -W 5 $(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' clab-axion-r1)")

	p.router("axion-r1", p.block("2. Change a policy, with automatic rollback", 0))
	p.shows("axion-r1", route, throughB, 1)
	p.shows("axion-r1", route, throughA, 1) // after a minute

	// Starts the ping of the page, and returns what it has printed in the end.
	ping := func() (stop func() string, done chan struct{}) {
		command := strings.TrimSpace(p.block("3. Disconnect a link", 0)) + " count 100"
		var out string
		var err error
		done = make(chan struct{})
		go func() {
			defer close(done)
			out, err = run(patience, "", "", "docker", "exec", "clab-axion-r1", "axion", command)
		}()
		time.Sleep(2 * time.Second)
		return func() string {
			<-done
			if err != nil {
				t.Errorf("%s: %v", command, err)
			}
			return out
		}, done
	}
	disconnect := p.block("3. Disconnect a link", 1)
	stop, _ := ping()
	p.router("axion-r2", disconnect)
	p.shows("axion-r1", route, throughB, 1)
	out, received := stop(), 0
	if m := regexp.MustCompile(`100 sent, (\d+) received`).FindStringSubmatch(out); m != nil {
		received, _ = strconv.Atoi(m[1])
	}
	if received < 95 {
		t.Errorf("the other path does not work, or too late:\n%s", out)
	}
	p.shows("axion-r1", "show interfaces eth1", "State:        up", 1) // after a minute
	p.router("axion-r1", p.block("3. Disconnect a link", 2))
	p.router("axion-r1", p.block("3. Disconnect a link", 3))
	p.shows("axion-r1", "show bgp", "Established", 4)
	p.shows("axion-r1", route, throughA, 1)

	stop, done := ping()
	p.router("axion-r1", p.block("4. Maintenance without packet loss", 0))
	p.shows("axion-r1", route, throughB, 1)
	p.router("axion-r2", disconnect)
	p.shows("axion-r1", "show bgp", " Idle ", 2)
	select {
	case <-done:
		t.Error("the ping was over before the link failed")
	default:
	}
	if out := stop(); !strings.Contains(out, "100 sent, 100 received") {
		t.Errorf("maintenance mode has lost packets:\n%s", out)
	}
	p.router("axion-r1", p.block("4. Maintenance without packet loss", 1))

	p.shell(p.block("Lab with FRR", 0))
	p.shell(strings.ReplaceAll(p.block("Lab with FRR", 2), "vtysh", "vtysh -c 'show version'"))
	p.shows("frr-edge1", "show bgp", "Established", 2)
	p.shows("frr-edge1", "show route filtered", "10.0.0.0/8", 1)
	p.shows("frr-edge1", "show route 203.0.113.1", "203.0.113.0/24", 1)
	if out := p.shell("docker exec clab-frr-provider vtysh -c 'show bgp ipv4 unicast'"); !strings.Contains(out, "192.0.2.0/24") {
		t.Errorf("FRR has no route from axion:\n%s", out)
	}
}
