//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/features/firewall"
	"github.com/routedbits/axion/internal/health"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/probe"
)

var ctx = context.Background()

func slots(t *testing.T, c *client.Client) string {
	t.Helper()
	l, err := client.Get[[]image.Slot](ctx, c, "/v1/system/software", nil)
	check(t, err)
	var s []string
	for _, x := range l {
		version := "-"
		if x.Manifest != nil {
			version = "ok"
		}
		s = append(s, fmt.Sprintf("%s:%s running=%v default=%v next=%v", x.Name, version, x.Running, x.Default, x.Next))
	}
	return strings.Join(s, " | ")
}

func wantSlots(t *testing.T, c *client.Client, want string) {
	t.Helper()
	got := ""
	for end := time.Now().Add(patience); time.Now().Before(end); time.Sleep(time.Second) {
		if got = slots(t, c); got == want {
			return
		}
	}
	t.Fatalf("slots:\n%s\nwant:\n%s", got, want)
}

func reboot(t *testing.T, v *vm, c *client.Client) {
	t.Helper()
	check(t, c.Do(ctx, "POST", "/v1/system/reboot", nil, nil, nil))
	v.wait() // QEMU runs with -no-reboot
}

// returning waits until a router is in service after it has restarted without traffic.
func returning(t *testing.T, c *client.Client) {
	t.Helper()
	work, err := client.Get[[]maintenance.Status](ctx, c, "/v1/maintenance", nil)
	check(t, err)
	if len(work) != 1 || work[0].Restart == nil || !work[0].Restart.Returning || work[0].Restart.Outcome != maintenance.Drained {
		t.Errorf("after a restart without traffic: %+v", work)
	}
	for end := time.Now().Add(patience); len(work) > 0; time.Sleep(time.Second) {
		if time.Now().After(end) {
			t.Fatal("does not return to service")
		}
		work, err = client.Get[[]maintenance.Status](ctx, c, "/v1/maintenance", nil)
		check(t, err)
	}
}

// brokenBundle is a correctly signed image whose user space does not start.
func brokenBundle(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	root, bundle := filepath.Join(dir, "root"), filepath.Join(dir, "broken.img")
	command(t, "unsquashfs", "-q", "-n", "-d", root, out+"axion.img")
	check(t, os.Remove(filepath.Join(root, "sbin/init")))
	command(t, "mksquashfs", root, filepath.Join(dir, "sq"), "-quiet", "-no-progress", "-comp", "gzip")
	command(t, "go", "run", "../../cmd/axtool", "sign", "../../keys/release.key", "broken", filepath.Join(dir, "sq"), bundle)
	return bundle
}

// TestLifeCycle follows a router from the ISO through upgrades.
func TestLifeCycle(t *testing.T) {
	const port = "18443"
	disk := drive(blankDisk(t))

	iso := boot(t, args(disk, nic(port), []string{"-cdrom", out + "axion.iso", "-boot", "d"})...)
	iso.configure(management("edge1") + `routing-options { router-id 10.0.2.15; autonomous-system 65000; }
protocols { bgp { group g { type external; neighbor 10.0.2.77 { peer-as 65010; } } } }
`)
	c := remote(t, port)
	i, err := client.Get[api.Info](ctx, c, "/v1/system", nil)
	check(t, err)
	if i.Slot != "" || i.Hostname != "edge1" {
		t.Errorf("live system: %+v", i)
	}
	t.Logf("live system: %d of %d MiB available", i.MemoryFree>>20, i.MemoryTotal>>20)
	m, err := client.Post[image.Manifest](ctx, c, "/v1/system/install", api.InstallRequest{Disk: "vda"})
	check(t, err)
	t.Logf("installed version %s", m.Version)
	version := regexp.QuoteMeta(m.Version)
	iso.shown("Axion " + version + ` \(live`)
	reboot(t, iso, c)

	start := func() (*vm, *client.Client) {
		v := boot(t, args(disk, nic(port))...)
		return v, remote(t, port)
	}
	v, c := start() // the configuration came along, or there would be no API
	v.shown(`Axion ` + version + ` \(slot a\)`)
	v.shown(`Axion empty \(slot b\)`)
	wantSlots(t, c, "a:ok running=true default=true next=false | b:- running=false default=false next=false")
	i, err = client.Get[api.Info](ctx, c, "/v1/system", nil)
	check(t, err)
	t.Logf("installed system: %d of %d MiB available", i.MemoryFree>>20, i.MemoryTotal>>20)
	// QEMU has no watchdog unless told so.
	if l, err := client.Get[[]logs.Entry](ctx, c, "/v1/logs", url.Values{"match": {"watchdog is active"}}); err != nil || len(l) == 0 {
		t.Errorf("no watchdog: %v, %v", l, err)
	}
	// The first commit after a start, and another name, leave BGP sessions alone.
	for _, conf := range []string{"domain-name example.net", "host-name edge2", "host-name edge1"} {
		check(t, c.Load(ctx, "text", "merge", strings.NewReader("system { "+conf+"; }")))
		check(t, c.Commit(ctx, api.CommitRequest{}))
	}
	if l, err := client.Get[[]logs.Entry](ctx, c, "/v1/logs", url.Values{"match": {"Restarting protocol"}}); err != nil || len(l) > 0 {
		t.Errorf("sessions restarted: %v, %v", l, err)
	}
	v.console() // asks for a login now
	v.send("admin\r")
	v.expect("Password: ")
	v.send(password + "\r")
	v.expect("admin@edge1> ")
	v.send("exit\r")
	v.expect(`\x1b\[2J`) // nothing is left for who comes next

	t.Run("tampered image is refused", func(t *testing.T) {
		b, err := os.ReadFile(out + "axion.img")
		check(t, err)
		b[len(b)/2] ^= 1
		if err := c.Upgrade(ctx, bytes.NewReader(b), api.UpgradeOptions{}, nil); err == nil || !strings.Contains(err.Error(), "checksum") {
			t.Errorf("err = %v", err)
		}
		wantSlots(t, c, "a:ok running=true default=true next=false | b:- running=false default=false next=false")
	})

	upgrade := func(file string) {
		t.Helper()
		f, err := os.Open(file)
		check(t, err)
		defer f.Close()
		check(t, c.Upgrade(ctx, f, api.UpgradeOptions{}, nil))
	}

	t.Run("interrupted upgrade", func(t *testing.T) {
		b, err := os.ReadFile(out + "axion.img")
		check(t, err)
		if err := c.Upgrade(ctx, bytes.NewReader(b[:len(b)/2]), api.UpgradeOptions{}, nil); err == nil {
			t.Error("half of an image was accepted")
		}
		// The boot loader has a damaged slot in its menu.
		reboot(t, v, c)
		v, c = start()
		wantSlots(t, c, "a:ok running=true default=true next=false | b:- running=false default=false next=false")
	})

	t.Run("checksums", func(t *testing.T) {
		b, err := os.ReadFile(out + "axion.img")
		check(t, err)
		l, err := client.Get[[]image.Slot](ctx, c, "/v1/system/software", nil)
		check(t, err)
		if want := fmt.Sprintf("%x", sha256.Sum256(b)); l[0].Manifest.FileSHA256 != want {
			t.Errorf("the running image has checksum %s, the file %s", l[0].Manifest.FileSHA256, want)
		}
		if err := c.Upgrade(ctx, bytes.NewReader(b), api.UpgradeOptions{SHA256: strings.Repeat("00", 32)}, nil); err == nil || !strings.Contains(err.Error(), "the image has the checksum") {
			t.Errorf("err = %v", err)
		}
	})

	// An image that crashes: one attempt, then back to the old one.
	upgrade(brokenBundle(t))
	wantSlots(t, c, "a:ok running=true default=true next=false | b:ok running=false default=false next=true")
	// It has no traffic when it restarts, and returns to service with the old image.
	check(t, c.Do(ctx, "POST", "/v1/maintenance/restart", nil, api.MaintenanceRequest{Minutes: 3}, nil))
	v.wait()
	broken := boot(t, args(disk, nic(port))...)
	broken.expect(`Axion broken \(slot b\)`)
	broken.expect(`Axion ` + version + ` \(slot a\)`)
	broken.expect(`Starting Axion broken from slot b`)
	broken.expect(`Kernel panic|not syncing`)
	broken.wait()
	v, c = start()
	returning(t, c)
	wantSlots(t, c, "a:ok running=true default=true next=false | b:ok running=false default=false next=false")

	// A good image confirms itself and stays.
	upgrade(out + "axion.img")
	reboot(t, v, c)
	v, c = start()
	wantSlots(t, c, "a:ok running=false default=false next=false | b:ok running=true default=true next=false")
	reboot(t, v, c)
	v, c = start()
	wantSlots(t, c, "a:ok running=false default=false next=false | b:ok running=true default=true next=false")

	// Staged, it waits until it is selected.
	func() {
		f, err := os.Open(out + "axion.img")
		check(t, err)
		defer func() { _ = f.Close() }()
		check(t, c.Upgrade(ctx, f, api.UpgradeOptions{Stage: true}, nil))
	}()
	wantSlots(t, c, "a:ok running=false default=false next=false | b:ok running=true default=true next=false")
	reboot(t, v, c)
	v, c = start()
	wantSlots(t, c, "a:ok running=false default=false next=false | b:ok running=true default=true next=false")
	check(t, c.Do(ctx, "POST", "/v1/system/software/select", nil, api.SelectRequest{Slot: "a"}, nil))
	wantSlots(t, c, "a:ok running=false default=false next=true | b:ok running=true default=true next=false")
	reboot(t, v, c)
	_, c = start()
	wantSlots(t, c, "a:ok running=true default=true next=false | b:ok running=false default=false next=false")
}

func TestUEFI(t *testing.T) {
	fw := []string{"-bios", "/usr/share/OVMF/OVMF.fd"}
	t.Run("disk", func(t *testing.T) {
		disk := drive(installed(t))
		v := boot(t, args(fw, disk, nic("18453"))...)
		v.configure(management("efi1"))
		c := remote(t, "18453")
		wantSlots(t, c, "a:ok running=true default=true next=false | b:- running=false default=false next=false")
		f, err := os.Open(out + "axion.img")
		check(t, err)
		defer f.Close()
		check(t, c.Upgrade(ctx, f, api.UpgradeOptions{}, nil))
		reboot(t, v, c)
		boot(t, args(fw, disk, nic("18453"))...)
		wantSlots(t, remote(t, "18453"), "a:ok running=false default=false next=false | b:ok running=true default=true next=false")
	})
	t.Run("iso", func(t *testing.T) {
		boot(t, args(fw, []string{"-cdrom", out + "axion.iso"})...).console()
	})
}

func TestRecoveryAndImmutability(t *testing.T) {
	disk := drive(installed(t))
	v := boot(t, args(disk, nic("18463"))...)
	v.configure(management("lost1"))
	reboot(t, v, remote(t, "18463"))

	v = boot(t, args(disk, nic("18463"))...)
	v.expect("Recovery")
	v.send("\x1b[B\x1b[B\r") // third entry of the boot menu
	v.console()              // no login
	v.run("show system commit", "configure", "rollback 0")
	v.send("show system\r")
	v.expect("host-name lost1")
}

const routerConfig = `
interfaces {
  eth1 { family inet { address 192.0.2.%[1]d/24; } family inet6 { address 2001:db8::%[1]d/64; } }
  dum0 { family inet { address 10.255.0.%[1]d/32; } }
  wg0 {
    family inet { address 10.99.0.%[1]d/24; }
    wireguard { private-key %[3]s; listen-port 51820;
      peer other { public-key %[4]s; endpoint 192.0.2.%[2]d:51820; allowed-ips [ 10.0.0.0/8 ]; persistent-keepalive 5; } }
  }
}
routing-options { router-id 10.255.0.%[1]d; autonomous-system 6500%[1]d; static { 10.%[1]d.0.0/16 { discard; } 10.250.0.0/16 { discard; } } }
policy-options {
  prefix-list AS65001 { prefix 10.1.0.0/16; }
  prefix-list AS65002 { prefix 10.2.0.0/16; }
  community SEEN { members 65535:1; }
  policy-statement PEER-IN { parameter pref { default 100; }
    term mine { from { prefix-list AS$peer-as; neighbor-as $peer-as; } then { local-preference $pref; community { add SEEN; } accept; } } }
  policy-statement OUT { term all { from { protocol static; } then accept; } }
}
protocols { bgp { group fabric { type external; peer-as 6500%[2]d; authentication-key s3cret; hold-time 9; export OUT;
  neighbor 10.99.0.%[2]d { import PEER-IN(pref=250); }
  neighbor 2001:db8::%[2]d { family inet; family inet6; } } } }
firewall { input PROTECT; filter PROTECT {
  term established { from { state [ established related ]; } then accept; }
  term api { from { interface eth0; protocol tcp; destination-port 8443; } then accept; }
  term wireguard { from { interface eth1; protocol udp; destination-port 51820; } then accept; }
  term bgp { from { interface [ wg0 eth1 ]; protocol tcp; destination-port 179; } then accept; }
  term ping { from { interface wg0; protocol icmp; } then accept; }
} }
`

// TestTwoRouters peers two routers over a WireGuard tunnel and over IPv6.
func TestTwoRouters(t *testing.T) {
	k1, p1, err := netif.GenerateKey()
	check(t, err)
	k2, p2, err := netif.GenerateKey()
	check(t, err)
	link := func(mode, mac string) []string {
		return []string{"-netdev", "socket,id=link," + mode + "=127.0.0.1:18499", "-device", "virtio-net-pci,netdev=link,mac=52:54:00:00:01:" + mac}
	}
	v1 := boot(t, args(drive(installed(t)), nic("18471"), link("listen", "01"))...)
	time.Sleep(time.Second) // the other end connects to it
	v2 := boot(t, args(drive(installed(t)), nic("18472"), link("connect", "02"))...)

	var routers []*client.Client
	for i, v := range []*vm{v1, v2} {
		v.configure(management(fmt.Sprintf("r%d", i+1)))
		c := remote(t, fmt.Sprintf("1847%d", i+1))
		key, pub := k1, p2
		if i == 1 {
			key, pub = k2, p1
		}
		check(t, c.Load(ctx, "text", "merge", strings.NewReader(fmt.Sprintf(routerConfig, i+1, 2-i, key, pub))))
		check(t, c.Commit(ctx, api.CommitRequest{Comment: "peering"}))
		routers = append(routers, c)
	}

	r1 := routers[0]
	established := func(want int) {
		t.Helper()
		var l []bird.Session
		for end := time.Now().Add(patience); time.Now().Before(end); time.Sleep(time.Second) {
			l, err = client.Get[[]bird.Session](ctx, r1, "/v1/bgp/sessions", nil)
			check(t, err)
			n := 0
			for _, s := range l {
				if s.State == "Established" {
					n++
				}
			}
			if n == want {
				return
			}
		}
		for i, c := range routers {
			for _, path := range []string{"/v1/wireguard", "/v1/neighbors", "/v1/interfaces"} {
				state, err := client.Get[json.RawMessage](ctx, c, path, nil)
				t.Logf("r%d %s: %s %v", i+1, path, state, err)
			}
		}
		t.Fatalf("want %d sessions, got %+v", want, l)
	}
	established(2)

	var routes api.Routes
	for end := time.Now().Add(patience); time.Now().Before(end) && len(routes.Routes) == 0; time.Sleep(time.Second) {
		routes, err = r1.Routes(ctx, bird.RouteQuery{For: "10.2.3.4"})
		check(t, err)
	}
	if len(routes.Routes) != 1 {
		t.Fatalf("routes: %+v", routes)
	}
	r := routes.Routes[0]
	if r.Prefix != "10.2.0.0/16" || r.ASPath != "65002" || r.LocalPref != "250" || r.Communities != "65535:1" || len(r.NextHops) != 1 || !strings.Contains(r.NextHops[0], "wg0") {
		t.Errorf("route: %+v", r)
	}
	// 10.250.0.0/16 is not in the peer's prefix list.
	filtered, err := r1.Routes(ctx, bird.RouteQuery{For: "10.250.0.0/16", Neighbor: "10.99.0.2"})
	check(t, err)
	if len(filtered.Routes) != 0 {
		t.Errorf("policy let a foreign prefix in: %+v", filtered.Routes)
	}

	tunnels, err := client.Get[[]netif.TunnelStatus](ctx, r1, "/v1/wireguard", nil)
	check(t, err)
	if len(tunnels) != 1 || len(tunnels[0].Peers) != 1 || tunnels[0].Peers[0].LastHandshake.IsZero() {
		t.Errorf("tunnels: %+v", tunnels)
	}
	// Terms count without being told to.
	filters, err := client.Get[[]firewall.Filter](ctx, routers[1], "/v1/firewall/filters", nil)
	check(t, err)
	packets := map[string]uint64{}
	for _, f := range filters {
		if slices.Contains(f.Places, "input") {
			for _, term := range f.Terms {
				packets[term.Name] = term.Packets
			}
		}
	}
	// Which side begins with BGP and WireGuard is up to them, and answers are
	// established. So is the connection to the API, which is older than the filter.
	if len(packets) != 6 || packets["wireguard"]+packets["established"] == 0 || packets["bgp"]+packets["established"] == 0 {
		t.Errorf("filters: %+v", filters)
	}

	// A change elsewhere must not disturb the sessions.
	before, err := client.Get[[]bird.Session](ctx, r1, "/v1/bgp/sessions", nil)
	check(t, err)
	check(t, r1.Edit(ctx, api.Operation{Op: "set", Path: []string{"interfaces", "dum1", "family", "inet", "address", "10.255.1.1/32"}}))
	check(t, r1.Commit(ctx, api.CommitRequest{}))
	undisturbed := func(why string) {
		t.Helper()
		after, err := client.Get[[]bird.Session](ctx, r1, "/v1/bgp/sessions", nil)
		check(t, err)
		if len(after) != len(before) {
			t.Fatalf("%s: sessions: %+v", why, after)
		}
		for i := range before {
			if before[i].Since != after[i].Since {
				t.Errorf("%s: session %s was reset", why, before[i].Neighbor)
			}
		}
	}
	undisturbed("commit")

	// Nor does the end of the daemon, however often: the other router asks through
	// the tunnel all the time.
	probing, stop := context.WithCancel(ctx)
	defer stop()
	sent, lost := 0, 0
	pinged := make(chan error, 1)
	go func() {
		pinged <- client.Stream(probing, routers[1], "POST", "/v1/probe", nil, api.ProbeRequest{Target: "10.99.0.1", IntervalMS: 200}, func(e api.ProbeEvent) error {
			if e.Result != nil {
				if sent++; e.Result.Kind != probe.Reply {
					lost++
				}
			}
			return nil
		})
	}()
	pid := func() int {
		l, err := client.Get[[]health.Service](ctx, r1, "/v1/services", nil)
		if err != nil {
			return 0
		}
		return l[slices.IndexFunc(l, func(s health.Service) bool { return s.Name == health.Axion })].PID
	}
	for range 3 {
		old := pid()
		check(t, r1.Do(ctx, "POST", "/v1/services/axion/restart", nil, nil, nil))
		for end, now := time.Now().Add(patience), old; now == 0 || now == old; now = pid() {
			time.Sleep(200 * time.Millisecond)
			if time.Now().After(end) {
				t.Fatal("the daemon does not come back")
			}
		}
	}
	undisturbed("restarts of the daemon")
	stop()
	check(t, <-pinged)
	if sent < 20 || lost > 0 {
		t.Errorf("%d of %d packets were lost while the daemon restarted", lost, sent)
	}

	// Cutting off the own access is undone by commit confirmed.
	check(t, r1.Edit(ctx, api.Operation{Op: "delete", Path: []string{"interfaces", "eth0"}}))
	short, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_ = r1.Commit(short, api.CommitRequest{ConfirmMinutes: 1}) // the answer cannot arrive
	short2, cancel2 := context.WithTimeout(ctx, 10*time.Second)
	defer cancel2()
	if _, err := client.Get[api.Info](short2, r1, "/v1/system", nil); err == nil {
		t.Error("still reachable, the change had no effect")
	}
	r1 = remote(t, "18471")
	established(2)

	i, err := client.Get[api.Info](ctx, r1, "/v1/system", nil)
	check(t, err)
	t.Logf("with BGP, WireGuard and firewall: %d of %d MiB available", i.MemoryFree>>20, i.MemoryTotal>>20)

	sourceCheck(t, r1, routers[1])
}

// sourceCheck asks the kernel that ships: how it looks up addresses in routing instances
// differs between versions. All other cases are in test/topology.
func sourceCheck(t *testing.T, r1, r2 *client.Client) {
	load := func(c *client.Client, mode, text string) {
		t.Helper()
		check(t, c.Load(ctx, "text", mode, strings.NewReader(text)))
		check(t, c.Commit(ctx, api.CommitRequest{}))
	}
	load(r2, "merge", `interfaces { dum5 { family inet { address 10.50.0.2/32; address 10.60.0.2/32; } family inet6 { address 2001:db8:50::2/128; address 2001:db8:60::2/128; } } }`)
	for mode, dropped := range map[string]map[string]uint64{
		"strict": {"50": 3, "60": 3},
		"loose":  {"50": 0, "60": 3},
	} {
		load(r1, "replace", management("r1")+fmt.Sprintf(`interfaces {
  eth1 { family inet { address 192.0.2.1/24; } family inet6 { address 2001:db8::1/64; } }
  dum5 { family inet { address 10.50.0.1/24; } family inet6 { address 2001:db8:50::1/64; } }
  dum6 { family inet { address 10.60.0.1/24; } family inet6 { address 2001:db8:60::1/64; } }
}
routing-instances { red { interface [ eth1 dum5 ]; } }
firewall { source-check { interface eth1 { family { inet %[1]s; inet6 %[1]s; } } } }`, mode))
		for _, f := range []struct{ name, target, own, other string }{
			{"inet", "192.0.2.1", "192.0.2.2", "10.%s.0.2"}, {"inet6", "2001:db8::1", "2001:db8::2", "2001:db8:%s::2"},
		} {
			ping := func(from string) (answers int) {
				t.Helper()
				check(t, client.Stream(ctx, r2, "POST", "/v1/probe", nil, api.ProbeRequest{Target: f.target, Source: from, Count: 3, IntervalMS: 200}, func(e api.ProbeEvent) error {
					if e.Result != nil && e.Result.Kind == probe.Reply {
						answers++
					}
					return nil
				}))
				return answers
			}
			count := func() uint64 {
				t.Helper()
				l, err := client.Get[[]firewall.Filter](ctx, r1, "/v1/firewall/filters", nil)
				check(t, err)
				i := slices.IndexFunc(l, func(x firewall.Filter) bool { return x.Name == firewall.SourceCheck })
				if i < 0 {
					t.Fatalf("no source check: %+v", l)
				}
				j := slices.IndexFunc(l[i].Terms, func(x firewall.Term) bool { return x.Name == "eth1/"+f.name })
				return l[i].Terms[j].Packets
			}
			for end := time.Now().Add(patience); ping(f.own) == 0; {
				if time.Now().After(end) {
					t.Fatalf("%s: %s does not reach %s", mode, f.own, f.target)
				}
			}
			before := count() // the interface may have been without addresses for a moment
			if n := ping(f.own); n != 3 || count() != before {
				t.Errorf("%s: %d of 3 packets from %s were answered, %d dropped", mode, n, f.own, count()-before)
			}
			for network, want := range dropped {
				from, before := fmt.Sprintf(f.other, network), count()
				ping(from)
				if got := count() - before; got != want {
					t.Errorf("%s: %d packets from %s were dropped, want %d", mode, got, from, want)
				}
			}
		}
	}
}

// TestInterfaceNames moves network cards around between boots.
func TestInterfaceNames(t *testing.T) {
	const port = "18481"
	disk := drive(installed(t))
	card := func(id, slot, mac, options string) []string {
		return []string{"-netdev", "user,id=" + id + options, "-device", "virtio-net-pci,netdev=" + id + ",addr=" + slot + ",mac=52:54:00:00:02:" + mac}
	}
	uplink := ",hostfwd=tcp:127.0.0.1:" + port + "-10.0.2.15:8443"
	want := func(c *client.Client, want string) {
		t.Helper()
		l, err := client.Get[[]netif.Link](ctx, c, "/v1/interfaces", nil)
		check(t, err)
		var s []string
		for _, x := range l {
			s = append(s, x.Name+"="+x.MAC[len(x.MAC)-2:])
		}
		slices.Sort(s)
		if got := strings.Join(s, " "); got != want {
			t.Errorf("interfaces %q, want %q", got, want)
		}
	}

	v := boot(t, args(disk, []string{"-nic", "none"}, card("up", "0x10", "aa", uplink))...)
	v.configure(management("names"))
	c := remote(t, port)
	want(c, "eth0=aa")
	reboot(t, v, c)

	// The kernel finds the new card first and would call it eth0. In that
	// case the API would not be reachable.
	v = boot(t, args(disk, []string{"-nic", "none"}, card("new", "0x8", "bb", ""), card("up", "0x10", "aa", uplink))...)
	c = remote(t, port)
	want(c, "eth0=aa eth1=bb")
	check(t, c.Do(ctx, "POST", "/v1/maintenance/restart", nil, api.MaintenanceRequest{Minutes: 3}, nil))
	v.wait()

	// The same machine as a clone: other addresses in the same slots.
	boot(t, args(disk, []string{"-nic", "none"}, card("new", "0x8", "dd", ""), card("up", "0x10", "cc", uplink))...)
	c = remote(t, port)
	want(c, "eth0=cc eth1=dd")
	returning(t, c)

	// Settings of the card itself.
	set := func(op string, path ...string) {
		t.Helper()
		check(t, c.Edit(ctx, api.Operation{Op: op, Path: append([]string{"interfaces", "eth1"}, path...)}))
	}
	set("set", "mac-address", "02:00:00:00:00:ee")
	set("set", "speed", "1g")
	check(t, c.Commit(ctx, api.CommitRequest{}))
	want(c, "eth0=cc eth1=ee")
	l, err := client.Get[[]api.Interface](ctx, c, "/v1/interfaces", nil)
	check(t, err)
	if h := l[1].Hardware; h == nil || h.Speed != 1000 || h.Duplex != "full" || h.Driver != "virtio_net" || h.PermanentMAC != "52:54:00:00:02:dd" {
		t.Errorf("hardware %+v", h)
	}
	set("delete", "mac-address")
	check(t, c.Commit(ctx, api.CommitRequest{}))
	want(c, "eth0=cc eth1=dd")
	time.Sleep(6 * time.Second)
	l, err = client.Get[[]api.Interface](ctx, c, "/v1/interfaces", nil)
	check(t, err)
	if r := l[0].Rates; r == nil || r.RxBits <= 0 || r.TxPackets <= 0 {
		t.Errorf("rates %+v", r) // the test itself causes traffic
	}
}
