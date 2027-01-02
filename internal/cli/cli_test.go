package cli

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/apitest"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/netif"
)

type rig struct {
	*Shell
	*apitest.Machine
	t      *testing.T
	out    *strings.Builder
	answer bool   // to confirmations
	block  string // input for load
}

func socket(t *testing.T) (*client.Client, *apitest.Machine) {
	t.Helper()
	return socketFor(t, func(h http.Handler) http.Handler { return h })
}

// socketFor is for tests that have to see the requests.
func socketFor(t *testing.T, around func(http.Handler) http.Handler) (*client.Client, *apitest.Machine) {
	t.Helper()
	s, m := apitest.New(t)
	path := filepath.Join(t.TempDir(), "sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: around(api.Local(s.Handler())), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return client.Unix(path), m
}

func newRig(t *testing.T) *rig {
	c, m := socket(t)
	r := &rig{Machine: m, t: t, out: &strings.Builder{}, answer: true}
	r.Shell = &Shell{Client: c, Out: r.out, User: "root", Host: "r1", Open: OpenFile,
		Confirm:   func(string) bool { return r.answer },
		ReadBlock: func() (string, error) { return r.block, nil }}
	return r
}

// run executes commands and returns the output of the last one.
func (r *rig) run(lines ...string) string {
	r.t.Helper()
	for _, l := range lines {
		r.out.Reset()
		if err := r.Run(context.Background(), l); err != nil {
			r.t.Fatalf("%s: %v", l, err)
		}
	}
	return r.out.String()
}

func (r *rig) fails(line, want string) {
	r.t.Helper()
	if err := r.Run(context.Background(), line); err == nil || !strings.Contains(err.Error(), want) {
		r.t.Errorf("%s: err = %v, want %q", line, err, want)
	}
}

func (r *rig) contains(got string, want ...string) {
	r.t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			r.t.Errorf("missing %q in:\n%s", w, got)
		}
	}
}

func TestConfigureSession(t *testing.T) {
	r := newRig(t)
	r.run("configure", "set system host-name r1", "edit protocols bgp group core")
	if p := r.Prompt(); p != "[edit protocols bgp group core]\nroot@r1# " {
		t.Errorf("prompt %q", p)
	}
	r.run("set type internal", "set neighbor 192.0.2.2 description \"to r2\"")
	r.contains(r.run("show"), "type internal;\nneighbor 192.0.2.2 {\n    description \"to r2\";\n}\n")
	r.fails("commit", "needs routing-options router-id")
	r.run("top", "set routing-options router-id 192.0.2.1", "set routing-options autonomous-system 65000")
	r.contains(r.run("show | compare"), "+  routing-options {", "+      autonomous-system 65000;")
	r.contains(r.run("commit check"), "configuration check succeeds")
	r.contains(r.run("commit comment \"first one\" confirmed 5"), "commit complete", "in 5 minutes")
	r.contains(r.run("run show system"), "will be rolled back at")
	r.contains(r.run("commit and-quit comment done"), "commit complete")
	if p := r.Prompt(); p != "root@r1> " {
		t.Errorf("prompt %q", p)
	}
	r.contains(r.run("show configuration protocols bgp"), "group core {")
	r.contains(r.run("show configuration | display set"), "set system host-name r1\n")
	r.contains(r.run("show configuration | display json"), `"host-name":"r1"`)
	r.contains(r.run("show system commit"), "0", "root", "done")

	r.run("configure", "delete system host-name", "commit")
	// What a commit has changed, and what an earlier one would change.
	r.contains(r.run("run show system commit 0"), "Commit 0", "-      host-name r1;")
	r.contains(r.run("run show system commit 1"), "done", "oldest commit")
	r.contains(r.run("run show system rollback 1"), "+      host-name r1;")
	r.contains(r.run("run show system rollback compare 1 0"), "-      host-name r1;")
	r.contains(r.run("run show system rollback 0"), "No differences")
	r.contains(r.run("run show system rollback 1 | display json"), `"from": "running"`, `"to": "1"`, "host-name r1")
	r.fails("run show system commit 7", "no commit 7")
	r.fails("run show system rollback compare 1", "usage")
	r.fails("run show system rollback 7", "no such commit")
	r.contains(r.run("rollback 1", "show | compare"), "+  system {")
	r.contains(r.run("show | compare 1"), "")
	r.answer = false
	if r.run("exit"); !r.configuring {
		t.Error("left, although the answer was no")
	}
	r.answer = true
	r.run("exit")
	r.contains(r.run("configure", "show | compare", "exit"), "")
	if s := r.run("show configuration"); strings.Contains(s, "host-name") {
		t.Errorf("changed without a commit: %s", s)
	}
	r.contains(r.run("sh conf | match NEIGH"), "neighbor 192.0.2.2 {\n")
}

func TestMovingAround(t *testing.T) {
	r := newRig(t)
	r.run("configure", "edit policy-options policy-statement P term a", "set then accept", "up", "set term b then reject")
	level := func(want string) {
		t.Helper()
		if got := strings.Join(r.path, " "); got != want {
			t.Errorf("at %q, want %q", got, want)
		}
	}
	level("policy-options policy-statement P")
	r.run("insert term b before a")
	r.contains(r.run("show"), "term b {\n    then {\n        reject;\n    }\n}\nterm a {")
	r.run("up")
	level("policy-options")
	r.run("exit")
	level("")
	r.fails("up", "already at the top")
	r.fails("edit bogus", "no such level")
	r.fails("edit system host-name", "no such level")
	r.fails("edit", "usage")
	r.run("exit")
	if r.configuring {
		t.Error("still configuring")
	}
}

func TestLoadFromURL(t *testing.T) {
	r := newRig(t)
	const from = "https://config.example.net/"
	r.Files = map[string]string{
		from + "a": "system { host-name one; }", from + "b": "system { domain-name example.net; }", from + "c": "set system host-name two\n",
		from + "wrong": "system {\n host-name x;\n bogus;\n}", from + "login": "\n<!DOCTYPE html><title>Login</title>", from + "empty": "\n", from + "comment": "# nothing\n", "https://[2001:db8::1]/a?b": "system { host-name six; }", from + "sum" + "c0ffee": "system { host-name three; }",
	}
	r.run("configure", "load replace "+from+"a", "load merge "+from+"b")
	r.contains(r.run("show"), "host-name one", "domain-name example.net")
	r.contains(r.run("load set "+from+"c"), "load complete")
	r.contains(r.run("show"), "host-name two", "domain-name example.net")
	r.fails("load replace "+from+"wrong", "line 3")
	r.fails("load replace "+from+"login", "a web page")
	r.fails("load replace "+from+"none", "404")
	r.fails("load replace "+from+"empty", "no configuration")
	r.fails("load replace "+from+"comment", "no configuration")
	r.fails("load replace sha256 c0ffee", "usage")
	r.fails("load replace "+from+"a "+from+"b", "unexpected")
	r.contains(r.run("show"), "host-name two", "domain-name example.net") // a failure changes nothing
	r.run("load replace " + from + "sum sha256 c0ffee")
	r.run("load merge " + from + "empty")
	if s := r.run("show"); !strings.Contains(s, "three") || strings.Contains(s, "domain-name") {
		t.Errorf("not replaced: %s", s)
	}
	r.contains(r.run(`load merge "https://[2001:db8::1]/a?b"`, "show"), "host-name six")
}

func TestLoad(t *testing.T) {
	r := newRig(t)
	r.block = "system { host-name a; }"
	r.run("configure", "load replace")
	r.block = "set system name-server 192.0.2.53"
	r.run("load set")
	r.block = "system { host-name b; }"
	r.contains(r.run("load merge"), "load complete")
	r.contains(r.run("show"), "host-name b;", "name-server 192.0.2.53;")
	r.block = "}"
	r.fails("load replace", "line 1")
	r.answer = false
	r.run("delete")
	r.contains(r.run("show"), "host-name b;")
	r.answer = true
	if out := r.run("delete", "show"); out != "" {
		t.Errorf("left: %s", out)
	}
}

func TestInterfaceTables(t *testing.T) {
	r := newRig(t)
	l := api.Interface{Link: netif.Link{Name: "eth0", Up: true, Carrier: true, MTU: 9000, Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}}, Description: "Uplink to A"}
	r.interfaceTable([]api.Interface{l})
	if out := r.out.String(); !strings.Contains(out, "up     Uplink to A  ") || strings.Contains(out, "192.0.2.1") {
		t.Errorf("table:\n%s", out)
	}
	r.contains(r.run("show interfaces addresses"),
		"eth0       192.0.2.1/24     static      -",
		"eth0       198.51.100.7/24  dynamic     -",
		"eth0       fe80::1/64       link-local  -")
	r.contains(r.run("show interfaces addresses | display json"), `"address": "198.51.100.7/24"`, `"dynamic": true`)
}

func TestShowCommands(t *testing.T) {
	r := newRig(t)
	for line, want := range map[string][]string{
		"show interfaces":          {"1.50 Gbps  12.35 kbps       5      9     1g  1500", "dum0       disabled  -"},
		"show bgp v red":           {"None."},
		"ping 192.0.2.1 i 1 c 1":   {"192.0.2.1"},
		"show interfaces eth0.200": {"  Class    Rate ", "  server   30m-95m "},
		"show interfaces bridge1":  {"eth5:     blocked", "vxlan10:  forwarding, isolated from other tunnels"},
		"show interfaces eth5":     {"Member of:", "bridge1"},
		"show interfaces vxlan10":  {"10010", "192.0.2.1 port 4789", "Remote:      198.51.100.1", "Remote:      203.0.113.1", "instance red"},
		"show interfaces l2tp1":    {"192.0.2.1 port 1701 to 198.51.100.1 port 1702 over UDP", "Tunnel ID:", "10, remote 20", "100, remote 200", "instance red"},
		"show interfaces eth0": {"eth0\n  State:        up for 1m", "Changes:      3, the last 1m", "02:00:00:00:00:01 (card: 52:54:00:00:00:01)",
			"1g, full duplex, negotiated", "0000:00:03.0, driver e1000", "1.50 Gbps", "250.00 kpps", "4,242", "crc 4", "collisions 11"},
		"show interfaces detail":                 {"eth0\n  State: ", "dum0\n  State:     disabled\n"},
		"show bgp neighbor 192.0.2.3":            {"Last error:", "Connection refused"},
		"show bgp":                               {"192.0.2.2  65001  Established", "192.0.2.3  65002  Active "},
		"show wireguard":                         {"wg0        A     default   disabled     2h ago ", "wg0        B     default   disabled      never ", "wg1        -     red       disabled "},
		"show wireguard wg0":                     {"wg0\n  State:       disabled\n  Instance:    default\n  Port:        51820\n  Public key:  PUB\n", "Last handshake:  20", " UTC\n", "never"},
		"show wireguard wg1":                     {"  Instance:    red\n  Port:        51821\n  Public key:  PUB1\n  Source:      192.0.2.1\n  Source:      2001:db8::9, no interface has this address\n"},
		"show firewall":                          {"discard over 20/s per source          5    300 B  ", "F              T           accept up to 7/s, log ", "accept up to 100.00 Mbps        912,345  1.0 GiB           4,711       6.0 MiB  input, output\n", "(default)   discard                       1,204,331  5.0 GiB ", "SPARE ", "not in use"},
		"show firewall input":                    {"F       T ", "input, output"},
		"show firewall forward":                  {"None."},
		"show firewall control-plane":            {"management"},
		"show firewall source-check":             {"source-check  eth1/inet6  discard ", "before all others"},
		"show firewall filter SPARE":             {"(default)"},
		"show route":                             {"* 10.0.0.0/8  BGP", "192.0.2.2  eth0", "valid  65001\n", "blackhole"},
		"show system":                            {"r1.example.net", "slot a", "1m1s", "128 MiB, 64 MiB available", "f1f2"},
		"show users":                             {"* -   root  super-user  console  -"},
		"show system disks":                      {"vda", "1024 MiB"},
		"show system software":                   {"9.9", "running, default", "next boot, not usable", "c0ffee"},
		"show system software b":                 {"not a system image"},
		"show log":                               {"info    bird     one\n", "error   kernel   TWO\n"},
		"show log | match two":                   {"kernel   TWO\n"},
		"request api-token":                      {"axt_", "set system services api token"},
		"req wire gen":                           {"Private key: ", "Public key:  "},
		"":                                       {""},
		"show route 10.0.0.1 neighbor 192.0.2.2": {"10.0.0.0/8"},
	} {
		r.contains(r.run(line), want...)
	}
	r.run("show route 10.0.0.1 neighbor 192.0.2.2")
	if r.Query.For != "10.0.0.1" || r.Query.Neighbor != "192.0.2.2" {
		t.Errorf("query %+v", r.Query)
	}
	r.Live = true
	r.contains(r.run("show system"), "ISO (not installed)")
	r.contains(r.run("show system software"), "None.")
}

func TestRequests(t *testing.T) {
	r := newRig(t)
	r.answer = false
	r.run("request system reboot", "request system install vda")
	if len(r.Calls) != 0 {
		t.Errorf("not confirmed, but did %v", r.Calls)
	}
	r.answer = true
	r.contains(r.run("request system reboot", "request system poweroff", "request system software rollback", "request system install vda"), "Version 9.9 is installed on vda")
	if got := strings.Join(r.Calls, ","); got != "reboot,poweroff,software rollback,install vda" {
		t.Errorf("calls %s", got)
	}
	file := filepath.Join(t.TempDir(), "img")
	if err := os.WriteFile(file, []byte("from file"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.contains(r.run("request system software add "+file), "Version 9.9 is ready")
	if r.Upgraded != "from file" {
		t.Errorf("uploaded %q", r.Upgraded)
	}
	r.Calls = nil
	r.contains(r.run("request system software add https://example.org/img"), "Version 9.9 is ready")
	r.run("request system software add http://example.org/img sha256 abcd")
	if got := strings.Join(r.Calls, ","); got != "fetch https://example.org/img,fetch http://example.org/img abcd" {
		t.Errorf("calls %s", got)
	}
	r.fails("request system software add /nonexistent", "no such file")
	r.fails("request system install vdz", "no such disk")
}

func TestUsageErrors(t *testing.T) {
	r := newRig(t)
	for line, want := range map[string]string{
		"bogus": "unknown command", "re": "incomplete", "show": "incomplete", "show inte x": "no interface x", "show inte x y": "usage",
		"show \"x": "not closed", "show configuration | frob": "supported here", "| match x": "missing command",
		"show log | match": "usage", "show route a b x": "unexpected argument", "request system install": "usage",
		"request system software add": "usage", "show system bogus": "unexpected argument",
		"show configuration bogus": "unknown statement",
	} {
		r.fails(line, want)
	}
	r.run("configure")
	for line, want := range map[string]string{
		"s x": "ambiguous", "commit frob": "unexpected", "commit confirmed 0": "at least a minute", "commit comment": "usage",
		"rollback x": "usage", "rollback 9": "no such commit", "insert term a": "usage", "show system | compare": "usage",
		"show | frob": "supported here", "set bogus": "unknown statement", "run bogus": "unknown command",
	} {
		r.fails(line, want)
	}
	if !r.configuring {
		t.Error("a failed run command left configuration mode")
	}
}

func TestCompletion(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	tab := func(line, want string, cands ...string) {
		t.Helper()
		got, cs := r.TabComplete(ctx, line)
		var words []string
		for _, c := range cs {
			words = append(words, c.Word)
		}
		if got != want || strings.Join(words, " ") != strings.Join(cands, " ") {
			t.Errorf("%q: %q %q", line, got, words)
		}
	}
	tab("sh", "show ")
	tab("show inte", "show interfaces ")
	tab("show interfaces du", "show interfaces dum0 ")
	tab("show interfaces eth0 ", "show interfaces eth0 ", "<enter>", "offload", "pluggables", "|")
	tab("show interfaces eth0 p", "show interfaces eth0 pluggables ")
	tab("show configuration sys", "show configuration system ")
	tab("request system in", "request system install ")
	tab("request system install ", "request system install vda ")
	tab("request system reb", "request system reboot ")
	tab("show route ", "show route ", "<enter>", "advertised", "bgp", "checks", "filtered", "received", "summary", "<address|prefix|name>", "inet", "inet6", "neighbor", "detail", "active", "instance", "after", "orlonger", "count", "|")
	tab("show route bgp ", "show route bgp ", "<enter>", "<address|prefix|name>", "inet", "inet6", "neighbor", "detail", "active", "instance", "after", "orlonger", "count", "origin-as", "through-as", "neighbor-as", "as-path", "as-path-length", "community", "rpki", "|")
	tab("show bgp neighbor 192.0.2.2 ", "show bgp neighbor 192.0.2.2 ", "<enter>", "detail", "instance", "routes", "received-routes", "advertised-routes", "|")
	tab("show bgp neighbor 192.0.2.2 rec", "show bgp neighbor 192.0.2.2 received-routes ")
	tab("show bgp neighbor 192.0.2.2 routes ", "show bgp neighbor 192.0.2.2 routes ", "<enter>", "<address|prefix|name>", "inet", "inet6", "detail", "active", "instance", "after", "orlonger", "count", "origin-as", "through-as", "neighbor-as", "as-path", "as-path-length", "community", "rpki", "|")
	tab("show route neighbor ", "show route neighbor 192.0.2.")
	tab("show route 10.0.0.0/8 ins", "show route 10.0.0.0/8 instance ")
	tab("request system software add ", "request system software add ", "<url|file|->")
	tab("request system software add x ", "request system software add x ", "<enter>", "sha256", "stage")
	tab("request system software add x st", "request system software add x stage ")
	tab("show log level w", "show log level warning ")
	tab("show log source b", "show log source bird ")
	tab("ping ", "ping ", "<host>")
	tab("show firewall ", "show firewall ", "<enter>", "control-plane", "filter", "forward", "input", "output", "source-check", "rules", "|")
	tab("show firewall filter ", "show firewall filter ", "F", "SPARE")
	tab("show firewall r", "show firewall rules ")
	tab("show bgp neighbor 192.0.2.2 |", "show bgp neighbor 192.0.2.2 | ")
	tab("show bgp | ", "show bgp | ", "display", "match", "no-more", "refresh")
	tab("show bgp | d", "show bgp | display ")
	tab("show bgp | display ", "show bgp | display ", "json", "request")
	tab("clear bgp neighbor 192.0.2.2 | display ", "clear bgp neighbor 192.0.2.2 | display request ")
	tab("show bgp neighbor 192.0.2.2 d", "show bgp neighbor 192.0.2.2 detail ")
	tab("show bgp | match ", "show bgp | match ", "<text>")
	tab("show bgp | refresh ", "show bgp | refresh ", "<seconds>", "<enter>")
	tab("show bgp | match x | ref", "show bgp | match x | refresh ")
	tab("show configuration system | display ", "show configuration system | display ", "json", "request", "set")
	tab("bogus | ", "bogus | ")
	tab("ping x count 3 si", "ping x count 3 size ")
	tab("monitor interfaces d", "monitor interfaces dum0 ")
	tab("request system service restart b", "request system service restart bird ")
	tab("bogus ", "bogus ")
	tab("show \"", "show \"")
	r.run("configure", "edit protocols bgp group G")
	tab("set neighbor 192.0.2.1 pa", "set neighbor 192.0.2.1 passive ")
	tab("set type ", "set type ", "external", "internal")
	tab("set p", "set p", "peer-as", "port", "passive")
	tab("run show bg", "run show bgp ")
	tab("show | ", "show | ", "compare", "display", "match", "no-more", "refresh")
	tab("show | c", "show | compare ")
	tab("run show bgp | display ", "run show bgp | display ", "json", "request")
	tab("commit con", "commit confirmed ")
	tab("commit confirmed ", "commit confirmed ", "<enter>", "<minutes>")
	tab("commit comment ", "commit comment ", "<text>")
	if !r.configuring {
		t.Error("completing a run command left configuration mode")
	}
}

// typist is a terminal with a script instead of a user.
type typist struct {
	io.Reader
	out strings.Builder
}

func (*typist) Size() (width, height int) { return 100, 30 }

func (t *typist) Write(b []byte) (int, error) { return t.out.Write(b) }

func TestInteractiveSession(t *testing.T) {
	c, m := socket(t)
	const eof = "\x04"
	term := &typist{Reader: strings.NewReader(
		"conf\t\rset sys\thost\tr9\rshow ?\rset system login user jo class super-user\r" +
			"set system login user jo authentication plain-text-password \"why? because\"\r" +
			"garbage\x03load merge\rsystem { name-server 192.0.2.53; }\r" + eof +
			"commit\r" + eof + "request system reboot\ryes\rbogus\r" + eof)}
	// Creating the first user ends the open console session.
	err := Interact(context.Background(), c, term, OpenFile)
	out := term.out.String()
	if !client.IsUnauthorized(err) || !strings.Contains(out, "commit complete") || !strings.Contains(out, "Possible completions") {
		t.Fatalf("err %v\n%s", err, out)
	}

	term = &typist{Reader: strings.NewReader("\rjo\rwrong password\rjo\rwhy? because\r" +
		"show configuration system\rrequest system reboot\ryes\rrequest system poweroff\r\rbogus\r" + eof)}
	if err := Interact(context.Background(), c, term, OpenFile); err != nil {
		t.Fatal(err)
	}
	out = term.out.String()
	for _, want := range []string{"login incorrect", "jo@r1> ", "host-name r9;", "name-server 192.0.2.53;", "error: unknown command: bogus"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "because") {
		t.Error("password was echoed")
	}
	if len(m.Calls) == 0 || m.Calls[len(m.Calls)-1] != "reboot" {
		t.Errorf("calls %v", m.Calls)
	}

	term = &typist{Reader: strings.NewReader("jo\rwhy? because\rexit\r")}
	if err := Interact(context.Background(), c, term, OpenFile); err != nil {
		t.Error(err)
	}
	for _, in := range []string{"a\rx\rb\rx\rc\rx\r", "", "a\r"} {
		if err := Interact(context.Background(), c, &typist{Reader: strings.NewReader(in)}, OpenFile); err == nil {
			t.Errorf("%q: logged in", in)
		}
	}
}

func TestClientErrors(t *testing.T) {
	c := client.Unix(filepath.Join(t.TempDir(), "none"))
	if err := (&Shell{Client: c, Out: io.Discard}).Run(context.Background(), "show system"); err == nil || strings.Contains(err.Error(), "http") {
		t.Errorf("err = %v", err)
	}
	if err := c.Do(context.Background(), "GET", "/", nil, make(chan int), nil); err == nil {
		t.Error("sent a channel")
	}
	var e *client.Error
	if errors.As(errors.New("x"), &e) || client.IsUnauthorized(nil) {
		t.Error("misclassified")
	}
}

// TestEnterIsOffered: help must say when a command is complete, and only then.
func TestEnterIsOffered(t *testing.T) {
	r := newRig(t)
	offered := func(line string) bool {
		cands, _ := r.Complete(context.Background(), line+" ")
		return slices.ContainsFunc(cands, func(c config.Candidate) bool { return c.Word == "<enter>" })
	}
	var walk func(prefix string, l []*command)
	walk = func(prefix string, l []*command) {
		for _, c := range l {
			line := prefix + c.name
			// These depend on the level, or are asked about elsewhere.
			if c.name != "exit" && c.name != "up" && c.name != "set" && c.name != "delete" && c.name != "run" && c.name != "load" {
				r.In = strings.NewReader("")
				configuring, path := r.configuring, r.path
				err := r.Run(context.Background(), line+" | display request")
				r.configuring, r.path = configuring, path
				works := err == nil || strings.Contains(err.Error(), "sends nothing")
				if got := offered(line); got != works {
					t.Errorf("%s: <enter> offered: %v, but %v", line, got, err)
				}
				walk(line+" ", c.sub)
			}
		}
	}
	walk("", operationalCommands)
	r.run("configure")
	walk("", configCommands)
	for line, want := range map[string]bool{
		"run show system": true, "run ping": false, "run ping 192.0.2.1": true, "run show log match": false, "run show log match match": true,
		"run show bgp instance": false, "run show bgp | display": false, "run show bgp | display json": true, "run show bgp | match": false, "run show bgp | refresh": true,
		"set system host-name": false, "set system host-name x": true, "commit comment": false, "commit comment x": true, "run": false, "delete": false,
		"run show route advertised neighbor 192.0.2.2": true, "run show nonsense": false, "run show rpki x": false,
	} {
		if got := offered(line); got != want {
			t.Errorf("%s: <enter> offered: %v", line, got)
		}
	}
}
