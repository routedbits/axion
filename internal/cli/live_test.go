package cli

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/apitest"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/probe"
)

// session is a user at a terminal.
func session(t *testing.T) (c *console, leave func()) {
	t.Helper()
	cl, _ := socket(t)
	c = newConsole()
	c.columns, c.lines = 160, 60
	done := make(chan error, 1)
	go func() { done <- Interact(context.Background(), cl, c, OpenFile) }()
	c.waitFor(t, "root@r1> ")
	return c, func() {
		t.Helper()
		c.press(t, "exit\r")
		if err := within(t, done); err != nil {
			t.Error(err)
		}
	}
}

func TestLogin(t *testing.T) {
	c, leave := session(t)
	defer leave()
	for _, want := range []string{"up 1m1s", "cpu ", " 42%", "of 128 MiB", "BGP sessions", "1,000,000 IPv4, 1 IPv6 routes",
		"! service axion: no answer", "Maintenance: Router, draining for 1h, new power supply, 2 more", "! BGP 192.0.2.3 (AS ", "! eth0: received light at -19 dBm (warning)"} {
		if !strings.Contains(c.text(), want) {
			t.Errorf("missing %q in %s", want, c.text())
		}
	}
}

func TestLoginTexts(t *testing.T) {
	r := newRig(t)
	r.run("configure", `set system login banner "Authorized use only\nGo away"`, `set system login message "Maintenance tonight"`,
		"set system login hide-status", `set system login user jo class super-user`,
		`set system login user jo authentication plain-text-password "why? because"`, "commit")
	term := &typist{Reader: strings.NewReader("jo\rwhy? because\rexit\r")}
	if err := Interact(context.Background(), r.Client, term, OpenFile); err != nil {
		t.Fatal(err)
	}
	out := term.out.String()
	banner, login, message := strings.Index(out, "only\r\nGo away\r\n"), strings.Index(out, "login: "), strings.Index(out, "Maintenance tonight\r\n")
	if banner < 0 || login < banner || message < login {
		t.Errorf("banner, login and message are at %d, %d, %d in %q", banner, login, message, out)
	}
	if strings.Contains(out, "cpu ") {
		t.Error("the status is shown although it is disabled")
	}
}

func TestLiveCommands(t *testing.T) {
	for line, want := range map[string][]string{
		"monitor":                  {"Interfaces", "BGP", "Routes", "Control plane protection", "Recent warnings", "TWO"},
		"monitor bgp":              {"established", "Activity", "192.0.2.2"},
		"monitor firewall":         {"Packets/s"},
		"monitor firewall input":   {"(default)", "Packets/s"},
		"monitor firewall forward": {"None."},
		"monitor interfaces":       {"Bandwidth", "eth0", "dum0"},
		"monitor interfaces eth0":  {"peak", "Errors:", "of 1g"},
		"monitor interfaces x":     {"there is no interface x"},
		"mtr 192.0.2.9 instance x": {`there is no routing instance "x"`},
		"mtr 192.0.2.9":            {"History", "192.0.2.9", "no answer", "100%"},
	} {
		t.Run(line, func(t *testing.T) {
			c, leave := session(t)
			c.press(t, line+"\r")
			for _, w := range want {
				c.waitFor(t, w)
			}
			c.press(t, "q")
			c.waitFor(t, "\x1b[?1049l")
			leave()
		})
	}
}

func TestInterruptedCommands(t *testing.T) {
	c, leave := session(t)
	c.press(t, "ping 192.0.2.9\r")
	c.waitFor(t, "seq=3")
	c.press(t, "\x03")
	c.waitFor(t, "0.0% loss")
	c.press(t, "monitor log level error\r")
	c.waitFor(t, "TWO")
	c.press(t, "\x03")
	c.press(t, "show system\r")
	c.waitFor(t, "Host name:")
	leave()
}

// TestTracerouteAppearsAtOnce: what is known is shown while the rest of the path
// is still examined.
func TestTracerouteAppearsAtOnce(t *testing.T) {
	c, leave := session(t)
	defer leave()
	c.press(t, "traceroute "+apitest.Slow.String()+"\r")
	c.waitFor(t, " 1  localhost (127.0.0.1)")
	c.waitFor(t, "0.50 ms")
	if strings.Contains(c.text(), "has not answered") {
		t.Error("it has ended")
	}
	c.press(t, "\x03")
	c.waitFor(t, "192.0.2.250 has not answered.")
}

func TestTools(t *testing.T) {
	r := newRig(t)
	r.contains(r.run("ping 192.0.2.9 count 2"), "Probing 192.0.2.9 (192.0.2.9) with 56 bytes", "64 bytes from 192.0.2.9: seq=2 ttl=60 time=3.00 ms",
		"192.0.2.9 is without name, in AS 65001", "2 sent, 2 received, 0.0% loss; min/avg/max/stddev 1.50/2.25/3.00/")
	if r.Probed.Hops != 0 || r.Probed.Count != 2 {
		t.Errorf("options %+v", r.Probed)
	}
	r.contains(r.run("ping 192.0.2.9"), "5 sent") // ends without a terminal
	out := r.run("traceroute 2001:db8::9 source 2001:db8::1 size 100 interval 0.2 hops 8 do-not-fragment")
	r.contains(out, "Path to 2001:db8::9 (2001:db8::9), at most 8 hops, 100 bytes\n",
		" 1  localhost (127.0.0.1) AS65001  0.50 ms  0.50 ms  0.50 ms\n 2  *  *  *\n 3  2001:db8::9 AS65001  12.00 ms  12.00 ms  12.00 ms\n")
	if o := r.Probed; o.Hops != 8 || o.Count != 3 || o.Size != 100 || o.Interval != 200*time.Millisecond || !o.DF || o.Source != netip.MustParseAddr("2001:db8::1") {
		t.Errorf("options %+v", o)
	}
	r.contains(r.run("mtr 192.0.2.9"), "10") // a report, without a terminal
	r.contains(r.run("monitor traffic eth0 count 3 filter \"tcp port 179\""), "Interface:eth0 Filter:tcp port 179 Count:3 Pcap:false")
	r.contains(r.run("monitor traffic eth0 pcap"), "Pcap:true")
	for line, want := range map[string]string{
		"ping": "usage", "ping x count": "needs a value", "ping x count 0": "from 1", "ping x interval 0": "0.1 to 60", "ping x size 5 size 5": "twice",
		"ping x family inet5": "one of inet, inet6", "ping 224.0.0.1": "cannot be probed", "ping 192.0.2.1 source 2001:db8::1": "families",
		"ping host.example": "no DNS here", "ping 192.0.2.1 source x": "ParseAddr", "traceroute x hops 65": "to 64", "mtr x size 1": "from 2",
		"monitor traffic": "usage", "monitor traffic x": "no interface", "monitor bgp": "terminal", "mtr": "usage",
	} {
		r.fails(line, want)
	}
}

func TestPathMTU(t *testing.T) {
	r := newRig(t)
	r.contains(r.run("ping 192.0.2.9 path-mtu"), "Searching the path MTU to 192.0.2.9 (192.0.2.9)\n",
		" 1500 bytes: too big, 127.0.0.1 reports MTU 1400\n", " 1400 bytes: 12.00 ms\n",
		"1400 bytes got through, 1401 did not.\n127.0.0.1 has reported the MTU 1400.\n")
	r.contains(r.run("ping 192.0.2.9 path-mtu source 192.0.2.1 | display json"), `"target": "192.0.2.9"`, `"mtu": 1400`, `"too_large": 1401`, `"results": [`, `"size": 1500`)
	if r.Probed.Source != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("options %+v", r.Probed)
	}
	for _, o := range []string{"count 3", "size 100", "interval 1"} {
		r.fails("ping 192.0.2.9 path-mtu "+o, "cannot be combined with "+strings.Fields(o)[0])
	}
	r.fails("traceroute 192.0.2.9 path-mtu", "unexpected")

	target := netip.MustParseAddr("192.0.2.9")
	for want, p := range map[string]probe.PathMTU{
		"192.0.2.9 has not answered.\n":                                                   {Interface: "eth0", InterfaceMTU: 1500, Complete: true},
		"1500 bytes got through, the MTU of eth0.\n":                                      {Reached: true, MTU: 1500, Interface: "eth0", InterfaceMTU: 1500, Complete: true},
		"1400 bytes got through, 1401 did not.\nNo router has reported a limit.\n":        {Reached: true, MTU: 1400, TooLarge: 1401, InterfaceMTU: 1500, Complete: true},
		"65535 bytes got through, the largest size of a packet.\n":                        {Reached: true, MTU: 65535, InterfaceMTU: 65536, Complete: true},
		"1280 bytes got through.\nThe search ended before it was complete.\n":             {Reached: true, MTU: 1280, InterfaceMTU: 1500},
		"192.0.2.9 has not answered.\n192.0.2.9 has reported a limit without its size.\n": {Limits: []probe.Limit{{From: target}}, Complete: true},
	} {
		var b strings.Builder
		(&Shell{Out: &b}).printPathMTU(target, p)
		if b.String() != want {
			t.Errorf("got %q, want %q", b.String(), want)
		}
	}
	var b strings.Builder
	s := &Shell{Out: &b}
	s.sizeLine(probe.Result{Round: 3, Kind: probe.Timeout, Size: 1500})
	s.sizeLine(probe.Result{Round: 1, Kind: probe.Failed, Detail: "operation not permitted", Size: 100})
	if got := b.String(); got != " 1500 bytes: no answer to 3 probes\n  100 bytes: failed: operation not permitted\n" {
		t.Errorf("got %q", got)
	}
}

func TestPingShowsFailures(t *testing.T) {
	var b strings.Builder
	s := &Shell{Out: &b}
	s.pingLine(probe.Result{Round: 1, Kind: probe.Unreachable, From: netip.MustParseAddr("192.0.2.1"), Detail: "too big", MTU: 1400})
	s.pingLine(probe.Result{Round: 2, Kind: probe.Timeout})
	if got := b.String(); got != "seq=1 unreachable from 192.0.2.1: too big, MTU 1400\nseq=2 timeout\n" {
		t.Errorf("got %q", got)
	}
}

func TestShowState(t *testing.T) {
	r := newRig(t)
	for line, want := range map[string][]string{
		"show log level error":                     {"error   kernel   TWO"},
		"show log source bird last 5":              {"bird     one"},
		"show log match ^t":                        {"TWO", "three"},
		"show metrics":                             {"axion_bgp_session_up{", "axion_service_healthy{service=\"bird\"} 1"},
		"show mac-addresses":                       {"02:00:00:00:00:03  vxlan10    bridge1  198.51.100.1", "02:00:00:00:00:04  eth5       bridge1  -"},
		"show mac-addresses eth5":                  {"02:00:00:00:00:04  eth5       bridge1  -"},
		"show mac-addresses 02:00:00:00:00:03":     {"02:00:00:00:00:03  vxlan10    bridge1  198.51.100.1"},
		"show neighbors":                           {"192.0.2.2  eth0       reachable  02:00:00:00:00:02"},
		"show route advertised neighbor 192.0.2.2": {"10.0.0.0/8"},
		"show route":                               {"10.0.0.0/8"},
		"show route filtered 192.0.2.1":            {"None.\n"},
		"show instances":                           {"default   1/2    1,000,000            0  eth0 eth0.200 l2tp1 bridge1 eth5 vxlan10 dum0", "red       0/0            0            1  -"},
		"show system packages":                     {"bird", "3.4.1-r0", "GPL-2.0-or-later", "stdlib"},
		"show system hardware":                     {"Manufacturer:   ACME", "Serial number:  S1", "Secure Boot:    off", "1 socket, 2 cores, 4 threads", "eth0       0000:01:00.0  8086:15f3  igc"},
		"show system cpu":                          {"2 processors", "load 1.50", "all", "94%"},
		"show system processes":                    {"bird", "73.5%", "ksoftirqd/1", "kernel", "1m1s"},
		"show system clock":                        {"State:     synchronized\nOffset:    1.5ms\n", "ntp.example.net", "192.0.2.123", "failed", "no answer"},
		"show system guest-agent":                  {"QEMU Standard PC, virtual", "ready", "turn off and restart                     no", "run commands, read files, set passwords  no", "guest-exec  refused       1  2h ago"},
		"show system memory":                       {"64 of 128 MiB", "BGP and RPKI are stopped until", "nothing could run", " UTC, ", "64 MiB         25%      1"},
		"request system resume-bgp":                {},
		"show maintenance":                         {"Router, draining", "new power supply", "192.0.2.2  Established      12           3  1.50 kbps  20 bps  eth0", "eth1          10  standby, draining  1m ", "192.0.2.2 cannot send its routes again", "Neighbor 192.0.2.3 in red, sessions closed", "Interface eth1, draining", "Input:", "2.50 kbps"},
		"show system lockout":                      {"None."},
		"clear system lockout":                     {"Cleared"},
		"show system backup":                       {"repo    failed"},
		"show system backup repo":                  {"ssh-ed25519 AAAA", "connection refused"},
		"request system backup push repo adopt":    {"Started"},
		"show system dynamic-dns":                  {"edge1.example.net", "up to date", "192.0.2.1 2001:db8::1"},
		"show system dynamic-dns lab.example.net":  {"eth1 has no address"},
		"request system dynamic-dns update edge1.example.net adopt": {"Started"},
		"show dns":                         {"example.org", "edited"},
		"show dns zone ns1 example.org":    {"example.org on ns1\n", "mail.example.net. MX, www.example.net. A"},
		"show dns history ns1 example.net": {"Edited", "89abcdef89ab"},
		"request dns record set ns1 example.net www A 192.0.2.9":  {"load complete"},
		"show system certificates":                                {"web          valid ", "CN=Fake CA", "new          missing "},
		"show system certificates new":                            {"no address for r2.example.net", "Next attempt:"},
		"show system certificate-authorities":                     {"internal   expired        20", "everywhere   CN=Example Root CA 1,O=Example", "internal   valid", "lab        not yet valid  20", "where named  CN=Lab"},
		"show system certificate-authorities internal":            {"CN=Example Root CA 1", "1111"},
		"request system certificate renew web":                    {"Started"},
		"show rpki":                                               {"cache  mgmt      up ", "192.0.2.9", "400,000", "lost   default   stopped "},
		"show rpki server cache":                                  {"cache\n  State:          up\n", "Instance:       mgmt\n", "192.0.2.9, port 3323\n", "RTR version 2", "session 7, serial 42", "400,000 IPv4, 100,000 IPv6", "1m15s ago", "in 58m45s, of 1h", "in 1h58m, of 2h"},
		"show rpki server":                                        {"lost\n  State:          stopped\n", "Stopped until", "because of insufficient memory"},
		"show rpki prefixes 192.0.2.0/24 as AS65001 server cache": {"192.0.2.0/24    /25  65001  cache"},
		"show rpki prefixes as 0":                                 {"None."},
		"show bmp":                                                {"collector  mgmt      connected ", "lost       default   waiting ", "unknown    default   unresolved"},
		"show bmp station collector":                              {"collector\n  State:        connected for 1h\n  Instance:     mgmt\n", "bmp.example.net (192.0.2.60), port 11019\n", "pre-policy, post-policy", "192.0.2.10:40112 to 192.0.2.60:11019", "1,234,567 bytes, the last 2h ago", "2,000 bytes, limit 64 MiB", "closed by the station, 1m"},
		"show bmp station":                                        {"lost\n  State:            waiting for 1m", "Failed attempts:  4", "in 2h", "connection refused, 1m", "unknown\n  State:         unresolved", "nowhere.example.net, port 11019\n"},
		"show interfaces router-advertisement":                    {"eth1                      30m     5m ago    3m25s", "eth1.30                     -          -       9s"},
		"show dhcp relay":                                         {"eth1       default   inet          12 ", "192.0.2.67 192.0.2.68\n", "red"},
		"show dhcp":                                               {"eth0       192.0.2.1/24  1h          192.0.2.254  192.0.2.53    192.0.2.254\n"},
		"show route summary":                                      {"default   inet       1,000,000  2,000,000              5\n", "red       inet6", "100.0 MiB"},
		"show system services":                                    {"bird     healthy    1h1m ", "bird    7\n", "axion    failed ", "ntp      healthy"},
		"show system services axion":                              {"no answer"},
		"show system services ntp":                                {"Sets the clock", "panic: broken", "A restart interrupts:  nothing"},
		"show system services bird":                               {"all BGP sessions", "5.0 MiB", "64.0 MiB, 25% used", "Ended by the kernel:   1"},
		"request system service restart ntp":                      {""},
		"show interfaces eth0.200":                                {"outer 200 (802.1ad), inner 100 (802.1q) on eth0"},
		"show interfaces bond0":                                   {"LACP, fast, at least 1 working", "02:00:5e:00:53:01", "eth2:    active, 0 failures", "eth3:    disabled, 2 failures", "eth4:    standby, no LACP from the other side, 0 failures"},
		"show interfaces eth3":                                    {"Member of:  bond0"},
		"show interfaces eth0 plug":                               {"eth0\n  State:          warning\n  Type:           SFP\n  Vendor:         ACME\n", "Serial number:  S1\n  Wavelength:     1310 nm\n  Read: ", "Received power     warning  -19 dBm ", "Laser bias"},
		"show interfaces eth0 offload":                            {"received on, sent off", "TCP on, other not possible", "GRO on, LRO not possible", "2 of 4", "256 of 4,096", "0      1,234,567        8     -        -\n", "0                   9\n"},
		"show interfaces offload":                                 {"eth0\n"},
		"show interfaces dum0 offload":                            {"None."},
		"show interfaces pluggables":                              {"eth0       warning  SFP   ACME    LR     -19 dBm       -2 dBm "},
		"show interfaces dum0 pluggables":                         {"None."},
		"show firewall":                                           {"Tracked connections: 12 of 1,000"},
		"show nat":                                                {"source     LAN            42", "Tracked connections: 12 of 1,000"},
		"show nat64":                                              {"Prefix:               64:ff9b::/96\n", "2 of 4,096\n", "up to 1,024, 2 in the largest\n", "too many sessions            1,500\n"},
		"show nat64 clients":                                      {"2001:db8:10::7  240.0.0.3           1h1m"},
		"show nat translations":                                   {"tcp       10.0.0.5:51000       198.51.100.7:443      established  192.0.2.10:51000  -                     4d23h\n", "time-wait    -                 [fd00::80]:80          1m5s\n"},
		"show nat translations 10.0.0.0/8":                        {"established  192.0.2.10:51000       4d23h"},
		"show firewall rules":                                     {"table inet axion"},
		"show system":                                             {"2, 42% busy, load 0.50", "100 MiB, 25 MiB used"},
		"show bgp neighbor 192.0.2.2":                             {"192.0.2.2, AS 65001\n  State:         Established", "Accepted"},
		"show bgp neighbor 192.0.2.2 detail":                      {"Extended message  yes          -", "Hostname          -            r2", "import 1,000, then restart (reached)", "import updates         9"},
		"show system version":                                     {"Axion:    1.0", "BIRD:     3.4.1-r0", "Slot:     a", "SHA-256:  c0ffee"},
		"show bgp summary":                                        {"Neighbors: 2, 1 established", "destinations", "192.0.2.2  65001  Established  -       3     -  -\n", "192.0.2.3  65002  Active"},
		"show bgp neighbor":                                       {"192.0.2.2, AS 65001", "192.0.2.3, AS 65002"},
		"show route 10.1.1.1 detail":                              {"10.0.0.0/8, BGP\n  State:                 active\n", "Next hop:              192.0.2.2 on eth0", "65001 (length 1)", "65535:65281 (no-export), 65001:1:2", "rt:65001:5", "Atomic aggregate:      yes", "RPKI:                  valid", "10.0.0.0/8, static\n  State:            not active\n", "Inactive reason:  lower preference"},
		"clear bgp neighbor 192.0.2.2 soft":                       {""},
		"request system service restart bird":                     {""},
	} {
		r.contains(r.run(line), want...)
	}
	// A time in the log is in UTC, and "since" takes it as it is.
	if at, _, _ := strings.Cut(r.run("show log match TWO"), " "); !strings.HasSuffix(at, "Z") || !strings.HasPrefix(r.run("show log since "+at), at) {
		t.Errorf("since does not accept %q:\n%s", at, r.run("show log since "+at))
	}
	if out := r.run("show log level error"); strings.Contains(out, "one") {
		t.Errorf("not filtered: %s", out)
	}
	r.Calls = nil
	r.run("clear bgp neighbor 192.0.2.2 soft", "clear bgp neighbor 192.0.2.2", "request system service restart axion")
	if got := strings.Join(r.Calls, ","); got != `clear "" 192.0.2.2 true,clear "" 192.0.2.2 false,restart axion` {
		t.Errorf("calls %s", got)
	}
	r.answer, r.Calls = false, nil
	r.run("clear bgp neighbor 192.0.2.2", "request system service restart bird")
	if len(r.Calls) > 0 {
		t.Errorf("not confirmed, but did %v", r.Calls)
	}
	r.answer = true
	for line, want := range map[string]string{
		"show bgp neighbor 192.0.2.77": "no neighbor", "clear bgp neighbor": "usage", "show bgp 192.0.2.2": "show bgp neighbor", "clear bgp neighbor 192.0.2.9": "no neighbor", "show log level loud": "one of",
		"show log match (": "missing closing", "show log since yesterday": "neither", "show log last x": "limit must be",
		"show firewall filter X": "no filter X", "monitor firewall filter X": "no filter X", "show firewall filter": "the name of one filter is needed", "show route instance x": "no routing instance", "show route vrf x inet6": "no routing instance", "show route inet inet6": "exclude each other", "request system service restart": "usage", "request system service restart x": "no such service", "show system services x": "no such service",
		"show interfaces eth0 x": "usage", "show interfaces detail pluggables": "usage", "show interfaces eth7 pluggables": "no interface eth7", "show interfaces pluggables x": "unexpected", "monitor interfaces a b": "usage", "show bgp neighbor a b": "unexpected", "show route advertised": "usage",
	} {
		r.fails(line, want)
	}
}

func TestMaintenance(t *testing.T) {
	r := newRig(t)
	r.Calls = nil
	r.run(`request maintenance start text "new fans" minutes 90`, "request maintenance start neighbor 192.0.2.3 vrf red", "request maintenance close-sessions", "request maintenance stop neighbor 192.0.2.3 instance red",
		"request maintenance start interface eth1", "request maintenance stop interface eth1 vrf red")
	if got, want := strings.Join(r.Calls, "\n"), `start "" "" "new fans" 1h30m0s
start "red" "192.0.2.3" "" 0s
close-sessions "" ""
stop "red" "192.0.2.3"
start "" "eth1" "" 0s
stop "red" "eth1"`; got != want {
		t.Errorf("calls\n%s", got)
	}
	r.answer, r.Calls = false, nil
	r.run("request maintenance close-sessions", "request maintenance close-sessions interface eth1", "request maintenance close-sessions interface eth1 vrf red")
	if len(r.Calls) > 0 {
		t.Errorf("not confirmed, but did %v", r.Calls)
	}
	r.run("request maintenance close-sessions neighbor 192.0.2.3 vrf red") // no session is up
	if len(r.Calls) != 1 {
		t.Errorf("asked although nothing is up: %v", r.Calls)
	}
	for line, want := range map[string]string{
		"request maintenance start 192.0.2.3": "unexpected", "request maintenance start minutes 0": "from 1 to", "request maintenance stop minutes 5": "unexpected",
		"request maintenance stop neighbor 192.0.2.9": "bad request",
	} {
		r.fails(line, want)
	}
}

func TestReboot(t *testing.T) {
	r := newRig(t)
	r.Calls = nil
	r.run("request system reboot", "request system reboot drain", `request system reboot drain minutes 30 text "new fans"`)
	if got := strings.Join(r.Calls, "\n"); got != "reboot\nrestart \"\" 10m0s\nrestart \"new fans\" 30m0s" {
		t.Errorf("calls\n%s", got)
	}
	r.fails("request system reboot minutes 5", "need drain")
	r.fails("request system reboot drain minutes 0", "from 1 to")
	r.answer, r.Calls = false, nil
	r.run("request system reboot drain")
	if len(r.Calls) > 0 {
		t.Errorf("not confirmed, but did %v", r.Calls)
	}
}

// TestShowRestart: what a restart waits for, and how its first wait has ended.
func TestShowRestart(t *testing.T) {
	st := maintenance.Status{
		Work:     maintenance.Work{Since: time.Now(), Restart: &maintenance.Restart{Before: []maintenance.Before{{Routes: 700}, {Routes: 800}}}},
		Progress: &maintenance.Progress{Interface: "eth0", Traffic: 2.5e6, Sessions: 1, Routes: 690},
	}
	show := func(want ...string) {
		t.Helper()
		var b strings.Builder
		(&Shell{Out: &b}).maintenance(st)
		for _, w := range want {
			if !strings.Contains(b.String(), w) {
				t.Errorf("missing %q in\n%s", w, b.String())
			}
		}
	}
	show("Router, draining before a restart", "Busiest", "eth0, 2.50 Mbps")
	st.Restart.Returning, st.Restart.Outcome, st.Restart.Traffic = true, maintenance.TimedOut, 3e6
	show("Router, returning to service", "at the end of the time, with 3.00 Mbps of traffic", "1, before 2", "690, before 1,500")
}

func TestRates(t *testing.T) {
	m, now := newMeter(), time.Unix(1000, 0)
	for i, x := range []struct {
		value uint64
		want  float64
	}{{100, 0}, {300, 100}, {300, 0}, {50, 0}, {150, 50}} { // the counter was reset once
		if got := m.rate("x", x.value, now.Add(time.Duration(2*i)*time.Second)); got != x.want {
			t.Errorf("reading %d: %v per second, want %v", i, got, x.want)
		}
	}
	for i := range 2 * historySize {
		m.rate("y", uint64(i), now.Add(time.Duration(i)*time.Second))
	}
	if n := len(m.history["y"]); n != historySize {
		t.Errorf("remembers %d rates", n)
	}
	if got := graph([]float64{1, 4, 2}, 4, 2); got[0] != "  █ " || got[1] != " ▄██" {
		t.Errorf("graph %q", got)
	}
}

func TestReadableNumbers(t *testing.T) {
	for d, want := range map[time.Duration]string{-time.Second: "0s", 61 * time.Second: "1m1s", 3 * time.Hour: "3h", 25 * time.Minute: "25m", 51 * time.Hour: "2d3h"} {
		if got := duration(d); got != want {
			t.Errorf("%v: %s, want %s", d, got, want)
		}
	}
	for n, want := range map[uint64]string{0: "0", 999: "999", 1000: "1,000", 1234567: "1,234,567"} {
		if got := count(n); got != want {
			t.Errorf("%d: %s, want %s", n, got, want)
		}
	}
	if got := age("before the start"); got != "before the start" {
		t.Errorf("age %q", got)
	}
}

func TestDisplayRequest(t *testing.T) {
	r := newRig(t)
	r.Client.SetToken("")
	for line, want := range map[string]string{
		"show interfaces":        "GET /v1/interfaces\n",
		"sh int eth0 | match up": "GET /v1/interfaces\n",
		"show route 10.0.0.0/8":  "GET /v1/routes?for=10.0.0.0%2F8\n",
		"show route":             "GET /v1/routes?family=inet\n",
		`show route bgp as-path "^174 (1|2)$" rpki valid count`:             "GET /v1/routes?as-path=%5E174+%281%7C2%29%24&count=true&family=inet&protocol=bgp&rpki=valid\n",
		"show route bgp 10.0.0.0/8 orlonger through-as 174 community 174:*": "GET /v1/routes?community=174%3A%2A&for=10.0.0.0%2F8&orlonger=true&protocol=bgp&through-as=174\n",
		"show route bgp origin-as 1 neighbor-as 2 as-path-length 3-4":       "GET /v1/routes?as-path-length=3-4&family=inet&neighbor-as=2&origin-as=1&protocol=bgp\n",
		"show route vrf default inet6 2001:db8::/32":                        "GET /v1/routes?family=inet6&for=2001%3Adb8%3A%3A%2F32\n",
		"clear bgp neighbor 192.0.2.2":                                      "POST /v1/bgp/clear\n{\n",
		"clear bmp station collector":                                       "POST /v1/bmp/clear\n{\n",
		"clear neighbors 192.0.2.2 vrf red":                                 "POST /v1/neighbors/clear\n{\n",
		"clear rpki server cache":                                           "POST /v1/rpki/clear\n{\n",
		"request system reboot":                                             "POST /v1/system/reboot\n",
		"request system software select b":                                  "POST /v1/system/software/select\n{\n  \"slot\": \"b\"\n}\n",
		"request system software add - stage":                               "PUT /v1/system/software?stage=true\n<the input as it is>\n",
		"request system clock set 2026-12-30 14:05":                         "POST /v1/system/clock\n{\n  \"time\": \"2026-12-30 14:05\"\n}\n",
		"ping 192.0.2.1":                                                    "POST /v1/probe\n{\n",
		"request speed-test 192.0.2.1":                                      "POST /v1/speed-test\n{\n",
		"monitor bgp":                                                       "GET /v1/bgp/sessions\n",
		"monitor interfaces eth0":                                           "GET /v1/interfaces\n",
		"monitor log":                                                       "GET /v1/logs?follow=",
		"monitor traffic eth0":                                              "GET /v1/capture?",
	} {
		r.In = strings.NewReader("image")
		if out := r.run(line + " | display request"); !strings.HasPrefix(out, want) {
			t.Errorf("%s: %q, want %q", line, out, want)
		}
	}
	if len(r.Calls) != 0 || r.Upgraded != "" || r.Probed.Target.IsValid() {
		t.Errorf("done: %q %q %+v", r.Calls, r.Upgraded, r.Probed)
	}
	r.fails("help | display request", "sends nothing")
	r.fails("show interfaces eth9 | display request", "no interface eth9")

	r.contains(r.run("configure", "set system host-name x | display request"), "PATCH /v1/config/candidate\n", `"host-name"`)
	r.contains(r.run("commit comment y | display request"), "POST /v1/config/commit\n", `"comment": "y"`)
	if out := r.run("exit | display request"); !r.configuring {
		t.Errorf("left configuration mode: %s", out)
	}
	if out := r.run("show | compare"); out != "" {
		t.Errorf("changed: %s", out)
	}
}

func TestSetClock(t *testing.T) {
	r := newRig(t)
	r.contains(r.run("request system clock set 2026-12-30 14:05"), "The clock is set to 20", "their time counts")
	if len(r.Calls) != 1 || r.Calls[0] != "clock 2026-12-30 14:05:00" {
		t.Errorf("calls %q", r.Calls)
	}
	r.fails("request system clock set", "usage")
	r.fails("request system clock set yesterday", "expected a time")
}

func TestUploadOverSSH(t *testing.T) {
	r := newRig(t)
	r.Open = nil
	r.fails("request system software add axion.img", "cannot use files of the router")
	r.fails("request system software add -", "without terminal")
	r.In = strings.NewReader("from pipe")
	r.contains(r.run("request system software add -"), "Version 9.9 is ready")
	if r.Upgraded != "from pipe" {
		t.Errorf("uploaded %q", r.Upgraded)
	}
	r.In = strings.NewReader("from pipe")
	if out := r.run("request system software add - stage"); !r.UpgradeOptions.Stage || !strings.Contains(out, "not used before") {
		t.Errorf("options %+v: %s", r.UpgradeOptions, out)
	}
	r.contains(r.run("request system software select b"), "slot b with version 9.9")
	r.fails("request system software select c", "a and b")
	r.fails("request system software select", "usage")
	r.In = strings.NewReader("from pipe")
	r.contains(r.run("request system software add - sha256 beef"), "SHA-256 of the image: c0ffee")
	if r.UpgradeOptions.SHA256 != "beef" || r.UpgradeOptions.Stage {
		t.Errorf("options %+v", r.UpgradeOptions)
	}
}

func TestStreamReportsErrors(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		e := json.NewEncoder(w)
		_ = e.Encode(logs.Entry{Message: "first"})
		_ = e.Encode(api.Error{Message: "it broke"})
	}))
	defer srv.Close()
	c := client.Remote(strings.TrimPrefix(srv.URL, "https://"), fingerprint(srv))
	var got []string
	err := client.Stream(context.Background(), c, "GET", "/", nil, nil, func(e logs.Entry) error { got = append(got, e.Message); return nil })
	if err == nil || err.Error() != "it broke" || len(got) != 1 {
		t.Errorf("got %q, %v", got, err)
	}
}

// TestJSON checks that every command that shows data can give it to programs.
func TestJSON(t *testing.T) {
	r := newRig(t)
	args := map[string]string{"ping": " 192.0.2.9", "traceroute": " 192.0.2.9", "mtr": " 192.0.2.9", "request speed-test": " 192.0.2.9", "advertised": " neighbor 192.0.2.2", "received": " neighbor 192.0.2.2", "filter": " F", "contents": " ns1 example.net", "history": " ns1 example.net", "zone": " ns1 example.net"}
	tested := 0
	var visit func(prefix string, cmds []*command)
	visit = func(prefix string, cmds []*command) {
		for _, c := range cmds {
			visit(prefix+c.name+" ", c.sub)
			line := prefix + c.name + cmp.Or(args[prefix+c.name], args[c.name])
			if !c.data {
				if c.run != nil && strings.HasPrefix(line, "show ") && c.name != "configuration" && c.name != "metrics" && c.name != "rules" {
					t.Errorf("%s cannot print JSON", line)
				}
				continue
			}
			if line == "monitor log" {
				continue // does not end
			}
			tested++
			if out := r.run(line + " | display json"); !json.Valid([]byte(out)) {
				t.Errorf("%s: not JSON:\n%s", line, out)
			}
		}
	}
	visit("", operationalCommands)
	if tested < 20 {
		t.Errorf("only %d commands", tested)
	}
	r.contains(r.run("show bgp neighbor 192.0.2.2 | display json"), `"neighbor": "192.0.2.2"`)
	r.contains(r.run("show rpki | display json"), `"stopped_until": "`)
	if out := r.run("show interfaces dum0 | display json"); strings.Contains(out, "eth0") {
		t.Errorf("not filtered: %s", out)
	}
	r.contains(r.run("traceroute 192.0.2.9 | display json"), `"reached": true`, `"as": "65001"`)
	if out := r.run("show bgp | display json | match peer_as"); strings.Count(out, "\n") != 2 {
		t.Errorf("got %q", out)
	}
	if out := r.run("show bgp"); strings.Contains(out, "{") {
		t.Error("JSON outlives its command")
	}
	r.fails("clear bgp neighbor 192.0.2.2 | display json", "unexpected")
	r.fails("show firewall rules | display json", "unexpected")
}

func fingerprint(srv *httptest.Server) string {
	return fmt.Sprintf("%x", sha256.Sum256(srv.Certificate().Raw))
}

// TestRecords: the value arrives as it would be in a zone, whatever the command line does
// with quotes.
func TestRecords(t *testing.T) {
	r := newRig(t)
	for line, want := range map[string]string{
		"set ns1 example.net www A 192.0.2.9":                       `set www A ["192.0.2.9"]`,
		"add ns1 example.net @ mx ttl 60 10 mail":                   `add @ mx 60 ["10 mail"]`,
		"delete ns1 example.net www AAAA":                           `delete www AAAA []`,
		`set ns1 example.net x TXT "v=spf1 -all; \"\\" plain`:       `set x TXT ["\"v=spf1 -all; \\\"\\\\\" \"plain\""]`,
		`set ns1 example.net @ CAA 0 issue "ca.example; account=1"`: `set @ CAA ["0 issue \"ca.example; account=1\""]`,
	} {
		r.contains(r.run("request dns record "+line), "load complete")
		if got := r.Calls[len(r.Calls)-1]; got != "zone ns1 example.net "+want {
			t.Errorf("%s: %s", line, got)
		}
	}
	r.fails("request dns record delete ns1 example.net www A 192.0.2.1", "usage")
	r.fails("request dns record set ns1 example.net www A", "usage")
	r.fails("request dns record set ns1 example.net www A ttl x 192.0.2.1", "number of seconds")
}
