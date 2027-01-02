//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"github.com/routedbits/axion/internal/features/nat"
	"github.com/routedbits/axion/internal/probe"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/cli"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/health"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/netif"
)

const customerConfig = `
interfaces {
  eth1 {
    family inet { address 192.0.2.%[1]d/24; } family inet6 { address 2001:db8::%[1]d/64; }
    unit 30 { vlan-id 30; family inet { address 198.18.30.%[1]d/24; } }
    unit 2 { vlan-tags { outer 0x88a8.200; inner 100; } family inet { address 198.18.100.%[1]d/24; } family inet6 { address 2001:db8:100::%[1]d/64; } }
  }
  wg0 {
    family inet { address 198.18.50.%[1]d/24; }
    wireguard { private-key %[3]s; listen-port 51820; routing-instance red; local-address 192.0.2.%[1]d;
      peer other { public-key %[4]s; endpoint 192.0.2.%[2]d:51820; allowed-ips 198.18.50.0/24; } }
  }
  gre1 { family inet { address 198.18.60.%[1]d/24; } tunnel { remote-address 192.0.2.%[2]d; routing-instance red; } }
  gre2 { family inet { address 198.18.61.%[1]d/24; } tunnel { remote-address 2001:db8::%[2]d; local-interface eth1; routing-instance red; } }
  ipip1 { family inet6 { address 2001:db8:62::%[1]d/64; } tunnel { remote-address 192.0.2.%[2]d; routing-instance red; } }
  l2tp1 { family inet { address 198.18.64.%[1]d/24; } l2tp { encapsulation ip; remote-address 192.0.2.%[2]d; local-interface eth1; routing-instance red;
    tunnel-id %[1]d; remote-tunnel-id %[2]d; session-id 10%[1]d; remote-session-id 10%[2]d; cookie 0000000%[1]d; remote-cookie 0000000%[2]d; } }
  l2tp2 { l2tp { encapsulation ip; remote-address 2001:db8::%[2]d; local-interface eth1; routing-instance red; tunnel-id 1%[1]d; remote-tunnel-id 1%[2]d; session-id 11%[1]d; remote-session-id 11%[2]d; }
    unit 5 { vlan-id 5; family inet { address 198.18.65.%[1]d/24; } } }
  l2tp3 { family inet { address 198.18.66.%[1]d/24; } l2tp { encapsulation udp; remote-address 2001:db8::%[2]d; local-interface eth1; routing-instance red; tunnel-id 2%[1]d; remote-tunnel-id 2%[2]d; session-id 12%[1]d; remote-session-id 12%[2]d; } }
  vxlan1 { family inet { address 198.18.67.%[1]d/24; } vxlan { vni 1; remote-address 192.0.2.%[2]d; local-interface eth1; routing-instance red; } }
  vxlan2 { vxlan { vni 2; remote-address 2001:db8::%[2]d; local-interface eth1; routing-instance red; } }
  bridge1 { bridge { member vxlan2; } unit 5 { vlan-id 5; family inet { address 198.18.68.%[1]d/24; } } }
  ipip2 { family inet6 { address 2001:db8:63::%[1]d/64; } tunnel { remote-address 2001:db8::%[2]d; local-interface eth1; routing-instance red; } }
}
routing-options { router-id 10.255.0.%[1]d; autonomous-system 6500%[1]d; }
system { services { speed-test { routing-instance red; allow [ 192.0.2.0/24 2001:db8::/64 ]; } } }
policy-options { policy-statement ALL { term all { then accept; } } }
routing-instances { red {
  interface eth1;
  routing-options { static { 10.%[1]d.0.0/16 { discard; } 2001:db8:%[1]d::/48 { discard; } } }
  protocols { bgp { group lab { type external; peer-as 6500%[2]d; import ALL; export ALL; family inet; family inet6;
    neighbor 192.0.2.%[2]d { family inet; } neighbor 2001:db8::%[2]d { family inet6; } } } }
} }
`

// natConfig makes r1 translate between two networks on r2 which do not know
// each other. Everything is in routing instances and on VLANs.
var natConfig = []string{`
interfaces {
  eth1 {
    unit 301 { vlan-id 301; family inet { address 10.77.0.1/24; } family inet6 { address 2001:db8:77::1/64; } }
    unit 302 { vlan-id 302; family inet { address 198.51.100.1/24; address 198.51.100.50/32; } }
  }
}
routing-instances { edge { interface [ eth1.301 eth1.302 ]; } }
nat {
  source { rule LAN { from { out-interface eth1.302; source-address 10.77.0.0/24; } then masquerade; } }
  destination { rule ONE { from destination-address 198.51.100.50/32; then address 10.77.0.2; } }
  nat64 { from source-address 2001:db8:77::/64; then masquerade; routing-instance edge; outside-routing-instance edge; }
}`, `
interfaces {
  eth1 {
    unit 301 { vlan-id 301; family inet { address 10.77.0.2/24; } family inet6 { address 2001:db8:77::2/64; } }
    unit 302 { vlan-id 302; family inet { address 198.51.100.2/24; } }
  }
}
routing-instances {
  lan { interface eth1.301; routing-options { static { 0.0.0.0/0 { next-hop 10.77.0.1; } ::/0 { next-hop 2001:db8:77::1; } } } }
  wan { interface eth1.302; }
}`}

// eventually runs a command over SSH until its output has the wanted text.
func (r sshUser) eventually(t *testing.T, command, want string) string {
	t.Helper()
	got := ""
	for end := time.Now().Add(patience); time.Now().Before(end); time.Sleep(time.Second) {
		if got, _ = r.run(nil, command); strings.Contains(got, want) {
			return got
		}
	}
	t.Fatalf("%s: no %q in\n%s", command, want, got)
	return ""
}

// sshUser runs commands with the client of OpenSSH and its default settings.
type sshUser struct {
	dir, port string
}

func (r sshUser) run(stdin *os.File, command string) (string, error) {
	cmd := exec.Command("ssh", "-p", r.port, "-i", filepath.Join(r.dir, "id"), "-o", "UserKnownHostsFile="+filepath.Join(r.dir, "known"),
		"-o", "StrictHostKeyChecking=accept-new", "-o", "BatchMode=yes", "admin@127.0.0.1", command)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestOperations works with two routers whose peering is in a routing
// instance, the way an operator does.
func TestOperations(t *testing.T) {
	dir := t.TempDir()
	command(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(dir, "id"))
	key, err := os.ReadFile(filepath.Join(dir, "id.pub"))
	check(t, err)
	link := func(mode, mac string) []string {
		return []string{"-netdev", "socket,id=link," + mode + "=127.0.0.1:18599", "-device", "virtio-net-pci,netdev=link,mac=52:54:00:00:03:" + mac}
	}
	card := nic("18571")
	card[1] += ",hostfwd=tcp:127.0.0.1:18522-10.0.2.15:22"
	machine := []string{"-smbios", "type=1,manufacturer=ACME,product=Router 9,serial=S-1234"}
	v1 := boot(t, args(drive(installed(t)), card, link("listen", "01"), machine)...)
	time.Sleep(time.Second)
	v2 := boot(t, args(drive(installed(t)), nic("18572"), link("connect", "02"))...)
	var private, public [2]string
	for i := range private {
		private[i], public[i], err = netif.GenerateKey()
		check(t, err)
	}
	var routers []*client.Client
	for i, v := range []*vm{v1, v2} {
		v.configure(management(fmt.Sprintf("r%d", i+1)))
		c := remote(t, fmt.Sprintf("1857%d", i+1))
		conf := fmt.Sprintf(customerConfig, i+1, 2-i, private[i], public[1-i]) + natConfig[i]
		if i == 0 {
			conf += `system { services { ssh { enable; } } login { user admin { authentication { ssh-key "` + strings.TrimSpace(string(key)) + `"; } } } }`
		}
		check(t, c.Load(ctx, "text", "merge", strings.NewReader(conf)))
		check(t, c.Commit(ctx, api.CommitRequest{}))
		routers = append(routers, c)
	}
	c := routers[0]
	ssh := sshUser{dir, "18522"}

	ssh.eventually(t, "show bgp neighbor 192.0.2.2", "Established")
	ssh.eventually(t, "show bgp neighbor 2001:db8::2", "Established")
	ssh.eventually(t, "show route 10.2.3.4 instance red detail", "192.0.2.2 on eth1")
	ssh.eventually(t, "show route 2001:db8:2::1 instance red detail", "on eth1")
	if out, _ := ssh.run(nil, "show route 10.2.3.4"); strings.Contains(out, "192.0.2.2") {
		t.Errorf("the route is not limited to its instance:\n%s", out)
	}
	for command, want := range map[string]string{
		"ping 192.0.2.2 instance red count 2":                         "2 received",
		"ping 2001:db8::2 instance red count 2":                       "2 received",
		"traceroute 192.0.2.2 instance red":                           "192.0.2.2",
		"ping 198.18.30.2 count 2":                                    "2 received", // VLANs are not in the instance of their card
		"ping 198.18.100.2 count 2 size 1472":                         "2 received",
		"ping 2001:db8:100::2 count 2":                                "2 received",
		"ping 198.18.50.2 count 5":                                    "received, 0.0% loss", // through the tunnel, whose packets are in the instance
		"ping 198.18.60.2 count 2":                                    "2 received",          // each kind of tunnel needs a module of its own
		"ping 198.18.61.2 count 2":                                    "2 received",
		"ping 2001:db8:62::2 count 2":                                 "2 received",
		"ping 2001:db8:63::2 count 2":                                 "2 received",
		"ping 198.18.64.2 count 3":                                    "received, 0.0% loss",
		"ping 198.18.65.2 count 3":                                    "received, 0.0% loss",
		"ping 198.18.66.2 count 3":                                    "received, 0.0% loss",
		"ping 198.18.67.2 count 3":                                    "received, 0.0% loss",
		"ping 198.18.68.2 count 3":                                    "received, 0.0% loss",
		"show interfaces eth1.2":                                      "outer 200 (802.1ad), inner 100 (802.1q) on eth1",
		"ping 192.0.2.2 count 1":                                      "0 received", // not reachable from the default instance
		"show neighbors":                                              "192.0.2.2",
		"request speed-test 10.0.2.2 port 9":                          "unable to connect", // as a user without rights
		"request speed-test 192.0.2.2 vrf red duration 2 bitrate 20m": "Total",
		"request speed-test 2001:db8::2 vrf red duration 2 bitrate 20m udp reverse": "Total",
		"request speed-test 198.18.30.2 duration 1":                                 "unable to connect", // not allowed, and in another instance
		"show speed-test":                      "waiting for tests",
		"show users":                           "10.0.2.2",
		"show system":                          "ACME Router 9",
		"show system hardware":                 "S-1234", // only root can read it
		"request system logout session 99999":  "there is no such login",
		"show system services":                 "kernel-log",
		"show system services axion":           "User:                  axion",
		"show route summary":                   "red",
		"show metrics":                         `routing_instance="red"`,
		"show firewall":                        "control-plane",
		"show firewall rules":                  "table inet axion",
		"show log source kernel last 5":        "kernel",
		"show interfaces":                      "eth1",
		"monitor traffic eth1 count 1 verbose": "IP",
	} {
		if out, _ := ssh.run(nil, command); !strings.Contains(out, want) {
			t.Errorf("%s: no %q in\n%s", command, want, out)
		}
	}
	// Not among the others, whose order is random: one of them shows the neighbor.
	if out, _ := ssh.run(nil, "ping 192.0.2.2 instance red count 1"); !strings.Contains(out, "1 received") {
		t.Errorf("no answer:\n%s", out)
	}
	if out, _ := ssh.run(nil, "clear neighbors 192.0.2.2 vrf red"); !strings.Contains(out, "Neighbors cleared: 1") {
		t.Errorf("clear neighbors:\n%s", out)
	}

	t.Run("nat", func(t *testing.T) {
		answers := func(address, instance string) (n int) {
			check(t, client.Stream(ctx, routers[1], "POST", "/v1/probe", nil, api.ProbeRequest{Target: address, Instance: instance, Count: 10, IntervalMS: 300}, func(e api.ProbeEvent) error {
				if e.Result != nil && e.Result.Kind == probe.Reply {
					n++
				}
				return nil
			}))
			return n
		}
		// The other side does not know the way back to 10.77.0.2.
		if n := answers("198.51.100.2", "lan"); n < 5 {
			t.Errorf("%d answers through the source rule", n)
		}
		if n := answers("198.51.100.50", "wan"); n < 5 {
			t.Errorf("%d answers through the destination rule", n)
		}
		if n := answers("64:ff9b::198.51.100.2", "lan"); n < 5 { // with modules and the kernel of the image
			t.Errorf("%d answers through NAT64", n)
		}
		if out, _ := ssh.run(nil, "show nat translations 2001:db8:77::2"); !strings.Contains(out, "198.51.100.1") {
			t.Errorf("translations of NAT64:\n%s", out)
		}
		out, _ := ssh.run(nil, "show nat | display json")
		var l []nat.Rule
		check(t, json.Unmarshal([]byte(out), &l))
		if len(l) != 2 || l[0].Connections == 0 || l[1].Connections == 0 {
			t.Errorf("rules: %+v", l)
		}
		for address, want := range map[string]string{"10.77.0.2": "198.51.100.1", "198.51.100.50": "10.77.0.2"} {
			if out, _ := ssh.run(nil, "show nat translations "+address); !strings.Contains(out, "icmp") || !strings.Contains(out, want) {
				t.Errorf("translations of %s:\n%s", address, out)
			}
		}
	})

	t.Run("sflow", func(t *testing.T) {
		collector, err := net.ListenPacket("udp", "127.0.0.1:0")
		check(t, err)
		defer func() { _ = collector.Close() }()
		_, port, _ := net.SplitHostPort(collector.LocalAddr().String())
		check(t, c.Load(ctx, "text", "merge", strings.NewReader("telemetry { sflow { agent-address 192.0.2.1; collector host { address 10.0.2.2; port "+port+"; } interface eth0 { sample-rate 10; } } }")))
		check(t, c.Commit(ctx, api.CommitRequest{}))
		for range 30 { // the traffic
			check(t, c.Do(ctx, "GET", "/v1/logs", nil, nil, nil))
		}
		check(t, collector.SetReadDeadline(time.Now().Add(patience)))
		b := make([]byte, 2000)
		for samples := false; !samples; { // the first may only have counters
			n, _, err := collector.ReadFrom(b)
			if err != nil {
				out, _ := ssh.run(nil, "show sflow")
				t.Fatalf("no samples: %v\n%s", err, out)
			}
			samples = n > 200 && bytes.HasPrefix(b, []byte{0, 0, 0, 5, 0, 0, 0, 1, 192, 0, 2, 1})
		}
	})

	t.Run("services recover", func(t *testing.T) {
		check(t, c.Do(ctx, "POST", "/v1/services/bird/restart", nil, nil, nil))
		restarted := func(name string, want int) {
			t.Helper()
			var l []health.Service
			for end := time.Now().Add(patience); time.Now().Before(end); time.Sleep(time.Second) {
				l, _ = client.Get[[]health.Service](ctx, c, "/v1/services", nil) // not while it restarts
				for _, s := range l {
					if s.Name == name && s.Healthy && s.Restarts == want {
						return
					}
				}
			}
			t.Fatalf("%s: want %d restarts, got %+v", name, want, l)
		}
		restarted("bird", 1)
		out := ssh.eventually(t, "show bgp neighbor 192.0.2.2", "Established")
		check(t, c.Do(ctx, "POST", "/v1/services/axion/restart", nil, nil, nil))
		time.Sleep(3 * time.Second)
		c = remote(t, "18571")
		restarted("axion", 0) // it counts from its own start
		if again := ssh.eventually(t, "show bgp neighbor 192.0.2.2", "Established"); strings.Contains(again, "Updates in") != strings.Contains(out, "Updates in") {
			t.Errorf("session changed:\n%s", again)
		}
		l, err := client.Get[[]logs.Entry](ctx, c, "/v1/logs", nil)
		check(t, err)
		if len(l) == 0 {
			t.Error("the log is empty")
		}
	})

	t.Run("offloads", func(t *testing.T) {
		before, err := ssh.run(nil, "show interfaces eth1 offload")
		check(t, err)
		if !strings.Contains(before, "GRO on") || !strings.Contains(before, "Interrupts") {
			t.Fatalf("unexpected defaults:\n%s", before)
		}
		check(t, c.Load(ctx, "text", "merge", strings.NewReader("interfaces { eth1 { offload { no-receive-merge; ring-size 128; } } }")))
		check(t, c.Commit(ctx, api.CommitRequest{}))
		ssh.eventually(t, "show interfaces eth1 offload", "GRO off")
		ssh.eventually(t, "show interfaces eth1 offload", "128 of")
		ssh.eventually(t, "ping 192.0.2.2 instance red count 2 size 1400", "2 received")
		check(t, c.Load(ctx, "set", "merge", strings.NewReader("delete interfaces eth1 offload")))
		check(t, c.Commit(ctx, api.CommitRequest{}))
		ring := regexp.MustCompile(`Ring size.*`)
		if after, _ := ssh.run(nil, "show interfaces eth1 offload"); !strings.Contains(after, "GRO on") || ring.FindString(after) != ring.FindString(before) {
			t.Errorf("the defaults are not back:\n%s\n%s", before, after)
		}
	})

	t.Run("management in an instance", func(t *testing.T) {
		check(t, c.Load(ctx, "text", "merge", strings.NewReader(`routing-instances { mgmt { interface eth0; routing-options { static { 0.0.0.0/0 { next-hop 10.0.2.2; } } } } } system { management-instance mgmt; }`)))
		short, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		_ = c.Commit(short, api.CommitRequest{ConfirmMinutes: 3}) // the answer cannot arrive
		// The router may still be moving eth0. Connections from before never get an answer.
		var err error
		for end := time.Now().Add(patience); time.Now().Before(end); time.Sleep(time.Second) {
			c = remote(t, "18571")
			confirm, cancel := context.WithTimeout(ctx, 10*time.Second)
			err = c.Do(confirm, "POST", "/v1/config/commit", nil, api.CommitRequest{}, nil)
			cancel()
			if err == nil {
				break
			}
		}
		check(t, err)
		ssh.eventually(t, "show bgp neighbor 192.0.2.2", "Established")
	})

	t.Run("BMP from an instance", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		check(t, err)
		defer l.Close()
		peers := make(chan string, 100)
		go func() {
			for {
				station, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer station.Close()
					for {
						// Version 3, length, type, and what follows.
						head := make([]byte, 6)
						if _, err := io.ReadFull(station, head); err != nil || head[0] != 3 {
							return
						}
						body := make([]byte, binary.BigEndian.Uint32(head[1:])-6)
						if _, err := io.ReadFull(station, body); err != nil {
							return
						}
						if head[5] == 3 && body[1]&0x80 == 0 { // a session with an IPv4 neighbor is up
							peers <- fmt.Sprintf("%s, kind %d, distinguisher %x", netip.AddrFrom4([4]byte(body[22:26])), body[0], body[2:10])
						}
					}
				}()
			}
		}()
		_, port, _ := net.SplitHostPort(l.Addr().String())
		check(t, c.Load(ctx, "text", "merge", strings.NewReader(`routing-instances { red { route-distinguisher 65001:7; } } routing-options { bmp { station outside { address 10.0.2.2; port `+port+`; routing-instance mgmt; } } }`)))
		check(t, c.Commit(ctx, api.CommitRequest{}))
		// The station is in one instance, and hears about sessions in another.
		select {
		case peer := <-peers:
			if peer != "192.0.2.2, kind 1, distinguisher 0000fde900000007" {
				t.Errorf("BMP reports a session with %s", peer)
			}
		case <-time.After(patience):
			t.Error("the station does not hear about the session in instance red")
		}
		ssh.eventually(t, "show bmp", "connected")
		ssh.eventually(t, "show bmp station outside", "to 10.0.2.2:"+port)
		if out, err := ssh.run(nil, "clear bmp station outside"); err != nil {
			t.Errorf("%v: %s", err, out)
		}
		ssh.eventually(t, "show bmp station outside", "closed by a user")
		ssh.eventually(t, "show bmp", "connected")
	})

	// The file server is outside of the virtual machine, reached from the
	// management instance.
	t.Run("download of an image", func(t *testing.T) {
		b, err := os.ReadFile(out + "axion.img")
		check(t, err)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(b) }))
		defer srv.Close()
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		url := "http://10.0.2.2:" + port + "/axion.img"
		if _, err := client.Post[image.Manifest](ctx, c, "/v1/system/software/fetch", api.FetchRequest{URL: url}); err == nil || !strings.Contains(err.Error(), "checksum") {
			t.Errorf("err = %v", err)
		}
		if out, err := ssh.run(nil, fmt.Sprintf("request system software add %s sha256 %x", url, sha256.Sum256(b))); err != nil || !strings.Contains(out, "is ready") {
			t.Errorf("%v\n%s", err, out)
		}
		wantSlots(t, c, "a:ok running=true default=true next=false | b:ok running=false default=false next=true")
	})
	t.Run("image through ssh", func(t *testing.T) {
		f, err := os.Open(out + "axion.img")
		check(t, err)
		defer f.Close()
		if out, err := ssh.run(f, "request system software add -"); err != nil || !strings.Contains(out, "is ready") {
			t.Errorf("%v\n%s", err, out)
		}
	})
}

// TestProviderMachine is the usual case: a single card, for everything, whose
// address comes from the provider.
func TestProviderMachine(t *testing.T) {
	const port = "18581"
	v := boot(t, args(drive(installed(t)), nic(port))...)
	v.configure(strings.Replace(management("vps1"), "family inet { address 10.0.2.15/24; }", "family inet { dhcp; } family inet6 { autoconf; }", 1))
	c := remote(t, port)
	shell := func(command, want string) {
		t.Helper()
		var b strings.Builder
		for end := time.Now().Add(patience); time.Now().Before(end); time.Sleep(time.Second) {
			b.Reset()
			sh := &cli.Shell{Client: c, Out: &b}
			if err := sh.Run(ctx, command); err != nil {
				b.WriteString(err.Error())
			}
			if strings.Contains(b.String(), want) {
				return
			}
		}
		t.Errorf("%s: no %q in\n%s", command, want, b.String())
	}
	shell("show dhcp", "10.0.2.15/24")
	shell("show interfaces eth0", "fec0::")
	shell("show route 192.0.2.1 detail", "10.0.2.2 on eth0") // the gateway of the provider, known to BGP
	shell("show route 2001:db8::1 detail", "on eth0")
	shell("show system services", "healthy")
	// A restart of the management must not take the address away.
	check(t, c.Do(ctx, "POST", "/v1/services/axion/restart", nil, nil, nil))
	time.Sleep(3 * time.Second)
	c = remote(t, port)
	shell("show dhcp", "10.0.2.15/24")
	shell("show log source axion match DHCP", "DHCP lease")
}
