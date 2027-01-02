package bird

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/test/feed"
)

// serve answers every command with the same reply and records the commands.
func serve(t *testing.T, greeting, reply string) (Daemon, chan string) {
	t.Helper()
	dir := t.TempDir()
	d := Daemon{Socket: filepath.Join(dir, "ctl"), Config: filepath.Join(dir, "bird.conf")}
	l, err := net.Listen("unix", d.Socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	cmds := make(chan string, 10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte(greeting))
			cmd, _ := bufio.NewReader(c).ReadString('\n')
			cmds <- strings.TrimSpace(cmd)
			_, _ = c.Write([]byte(reply))
			_ = c.Close()
		}
	}()
	return d, cmds
}

const hello = "0001 BIRD 3.4.1 ready.\n"

const sessions = `2002-Name       Proto      Table      State  Since         Info
1002-static4    Static     master4    up     00:48:58.002  
1006-  Created:            00:48:58.002
   Channel ipv4
     Routes:         3 imported, 0 exported, 3 preferred
 
1002-bgp_a      BGP        ---        up     00:49:01.933  Established   
1006-  Description:        ACME: east
   BGP state:          Established
     Neighbor address: 127.0.0.2
     Neighbor AS:      4200000001
     Local AS:         65000
     Neighbor ID:      2.2.2.2
     Local capabilities
       Route refresh
     Neighbor capabilities
       Multiprotocol
         AF announced: ipv4 ipv6
       Graceful restart
         Restart time: 120
         AF preserved:
       Hostname: r1
     Session:          external multihop AS4
     Source address:   127.0.0.1
     Hold timer:       212.551/240
     Keepalive timer:  65.973/80
     TX pending:       12 bytes
     Send hold timer:  161.947/180
     BFD:              up
   Channel ipv4
     State:          UP
     Import state:   UP
     Export state:   READY
     Preference:     100
     Receive limit:  2000 [HIT]
       Action:       disable
     Import limit:   1000
       Action:       restart
     Routes:         5 imported, 1 filtered, 4 exported, 2 preferred
     Route change stats:     received   rejected   filtered    ignored   RX limit      limit   accepted
       Import updates:             11          0          1          0          0          0         10
       Import withdraws:            2          0        ---          0        ---        ---          0
       Export updates:              9          1          0          0        ---          0          7
       Export withdraws:            3        ---        ---          0        ---        ---          1
     BGP Next hop:   127.0.0.1
     Pending 3 attribute sets with total 7 prefixes to send
   Channel ipv6
     Routes:         0 imported, 0 exported, 0 preferred
 
1002-bgp_c      BGP        ---        start  00:48:58.002  Active        Socket: Connection refused
1006-  BGP state:          Active
     Neighbor address: fe80::2%eth0
     Last error:       Socket: Connection refused
 
0000 
`

func TestSessions(t *testing.T) {
	d, cmds := serve(t, hello, sessions)
	got, err := d.Sessions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []*Session{
		{Neighbor: "127.0.0.2", PeerAS: 4200000001, LocalAS: 65000, Description: "ACME: east", State: "Established", Since: "00:49:01.933",
			protocol: "bgp_a", PeerID: "2.2.2.2", LocalAddress: "127.0.0.1", Kind: "external multihop AS4", HoldTimer: "212.551/240", KeepaliveTimer: "65.973/80",
			SendHoldTimer: "161.947/180", Pending: "12 bytes", Other: []string{"BFD:              up"},
			LocalCapabilities: []*Capability{{Name: "Route refresh"}},
			Capabilities: []*Capability{{Name: "Multiprotocol", Details: []string{"AF announced: ipv4 ipv6"}},
				{Name: "Graceful restart", Details: []string{"Restart time: 120"}}, {Name: "Hostname", Details: []string{"r1"}}},
			Families: []*Family{{
				Name: "inet", Imported: 5, Filtered: 1, Kept: true, Exported: 4, Active: 2, State: "UP", Limit: 1000,
				UpdatesReceived: 11, WithdrawsReceived: 2, UpdatesSent: 7, WithdrawsSent: 1,
				ImportState: "UP", ExportState: "READY", Preference: 100, NextHop: "127.0.0.1", Pending: 7,
				Limits: []*Limit{{Name: "receive", Routes: 2000, Action: "disable", Hit: true}, {Name: "import", Routes: 1000, Action: "restart"}},
				Changes: []*Changes{{Name: "import updates", Received: 11, Filtered: 1, Accepted: 10}, {Name: "import withdraws", Received: 2},
					{Name: "export updates", Received: 9, Rejected: 1, Accepted: 7}, {Name: "export withdraws", Received: 3, Accepted: 1}},
			}, {Name: "inet6"}}},
		{Neighbor: "fe80::2%eth0", State: "Active", Since: "00:48:58.002", LastError: "Socket: Connection refused", Families: []*Family{}, protocol: "bgp_c"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v %+v", got[0], got[1])
	}
	if c := <-cmds; c != "show protocols all" {
		t.Errorf("sent %q", c)
	}
}

const routes = "1007-Table master4:\n" +
	" 10.9.0.0/16          blackhole [static4 00:48:58.002] * (200)\n" +
	"1012-\tpreference: 200\n \tsource: static\n" +
	"1008-\tInternal route handling values: 0L 5G 0S id 1\n" +
	"1007-                     unicast [bgp_b 00:49:01.933 from 127.0.0.1] (100/10) [AS65000i]\n" +
	" \tvia 192.0.2.1 on eth0 weight 1\n \tvia 192.0.2.2 on eth1 weight 1\n" +
	"1012-\tsource: BGP\n \tbgp_origin: IGP\n \tbgp_path: 65000 65001\n \tbgp_med: 5\n \tbgp_local_pref: 100\n" +
	" \tbgp_community: (65000,1) (65000,2)\n \tbgp_large_community: (65000, 1, 2)\n" +
	"1007-\n Table master6:\n 2001:db8::/48      unicast [direct1 00:49:12.886] * (240)\n \tdev eth0\n1012-\tsource: device\n0000 \n"

func TestRoutes(t *testing.T) {
	d, cmds := serve(t, hello, routes)
	got, err := d.Routes(context.Background(), RouteQuery{For: "10.9.0.0/16", Limit: 3})
	if err != nil || got.Truncated || got.Total != 3 {
		t.Fatalf("%+v, %v", got, err)
	}
	want := []*Route{
		{Prefix: "10.9.0.0/16", Active: true, Type: "discard", Protocol: "static", Preference: 200, NextHops: []string{}, Age: "00:48:58.002"},
		{Prefix: "10.9.0.0/16", Type: "unicast", Protocol: "BGP", Preference: 100, From: "127.0.0.1", Age: "00:49:01.933",
			NextHops: []string{"192.0.2.1 on eth0 weight 1", "192.0.2.2 on eth1 weight 1"}, ASPath: "65000 65001", Origin: "IGP",
			LocalPref: "100", MED: "5", Communities: "65000:1 65000:2 65000:1:2", InactiveReason: ByPreference},
		{Prefix: "2001:db8::/48", Active: true, Type: "unicast", Protocol: "device", Preference: 240, NextHops: []string{"dev eth0"}, Age: "00:49:12.886"},
	}
	for _, r := range got.Routes {
		r.session, r.metric, r.origin = "", "", ""
	}
	if !reflect.DeepEqual(got.Routes, want) {
		for _, r := range got.Routes {
			t.Errorf("got %+v", r)
		}
	}
	<-cmds
	if got, err = d.Routes(context.Background(), RouteQuery{For: "10.9.0.0/16", Limit: 1}); err != nil || !got.Truncated || len(got.Routes) != 1 || got.Total != 3 {
		t.Errorf("limit: %+v, %v", got, err)
	}
}

// TestRouteAttributes gets a route with about everything from a real neighbor.
func TestRouteAttributes(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	d := start(t, `router id 1.1.1.1; ipv4 table master4; ipv6 table master6; protocol device {} protocol bgp `+ProtocolName("", netip.MustParseAddr("127.0.0.2"))+` {
  local 127.0.0.1 port 17903 as 65001; neighbor 127.0.0.2 port 17904 as 65001; multihop; ipv4 { import limit 10 action restart; import all; export none; }; }`)
	start(t, `router id 2.2.2.2; protocol device {} protocol static { ipv4 { import filter {
  bgp_path.prepend(65010); bgp_path.prepend(65009); bgp_origin = ORIGIN_EGP; bgp_med = 50; bgp_local_pref = 300;
  bgp_community.add((65535,65281)); bgp_ext_community.add((rt,65001,5)); bgp_large_community.add((65001,1,2)); accept; }; }; route 10.0.0.0/8 blackhole; }
protocol bgp b { local 127.0.0.2 port 17904 as 65001; neighbor 127.0.0.1 port 17903 as 65001; multihop; connect delay time 1; connect retry time 1; error wait time 1, 1; ipv4 { import none; export all; }; }`)
	var l []*Route
	for range 150 {
		p, _ := d.Routes(context.Background(), RouteQuery{Neighbor: "127.0.0.2"})
		if l = p.Routes; len(l) > 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(l) != 1 {
		t.Fatalf("routes: %+v", l)
	}
	l[0].Age, l[0].session, l[0].metric, l[0].origin = "", "", "", ""
	want := &Route{Prefix: "10.0.0.0/8", Type: "unreachable", Protocol: "BGP", Preference: 100, From: "127.0.0.2", NextHops: []string{}, ASPath: "65009 65010",
		Origin: "EGP", LocalPref: "300", MED: "50", Communities: "65535:65281 65001:1:2", ExtendedCommunities: "rt:65001:5", BGPNextHop: "127.0.0.2", ResolvedVia: "127.0.0.2"}
	want.Active = l[0].Active
	if !reflect.DeepEqual(l[0], want) {
		t.Errorf("got  %+v\nwant %+v", l[0], want)
	}
	s, err := d.Sessions(context.Background())
	if err != nil || len(s) != 1 || len(s[0].Other) > 0 || len(s[0].LocalCapabilities) == 0 || len(s[0].Capabilities) == 0 || s[0].SendHoldTimer == "" {
		t.Fatalf("sessions: %+v, %v", s, err)
	}
	if f := s[0].Families[0]; len(f.Changes) != 4 || len(f.Limits) != 1 || f.Limits[0].Action != "restart" || f.ImportState != "UP" {
		t.Errorf("family: %+v", f)
	}
}

func TestRareRouteAttributes(t *testing.T) {
	d, _ := serve(t, hello, "1007-Table master4:\n 10.0.0.0/8  unicast [bgp_b 00:49:01.933 from 192.0.2.1] * (100/10) [i]\n \tvia 192.0.2.1 on eth0\n"+
		"1012-\tigp_metric: 10\n \tbgp_path: \n \tbgp_originator_id: 3.3.3.3\n \tbgp_cluster_list: 4.4.4.4 5.5.5.5\n \tbgp_aggregator: 6.6.6.6 AS65006\n"+
		" \tbgp_atomic_aggr: \n \tbgp_otc: 65007\n \tbgp_aigp: 20\n \tbgp_unknown_99: 01 02\n0000 \n")
	p, err := d.Routes(context.Background(), RouteQuery{For: "10.0.0.0/8"})
	if err != nil || len(p.Routes) != 1 {
		t.Fatal(p, err)
	}
	r := p.Routes[0]
	if r.ASPath != "" || r.IGPMetric != "10" || r.OriginatorID != "3.3.3.3" || r.ClusterList != "4.4.4.4 5.5.5.5" || r.Aggregator != "6.6.6.6 AS65006" ||
		!r.AtomicAggregate || r.OnlyToCustomer != "65007" || r.AIGP != "20" || !slices.Equal(r.Other, []string{"bgp_unknown_99: 01 02"}) {
		t.Errorf("%+v", r)
	}
}

func TestRouteQueries(t *testing.T) {
	for _, tt := range []struct {
		q    RouteQuery
		want string // "" means rejected
	}{
		{RouteQuery{}, "show route table master4 count"},
		{RouteQuery{For: "192.0.2.1"}, "show route for 192.0.2.1 all table master4"},
		{RouteQuery{For: "192.0.2.1/24"}, "show route 192.0.2.0/24 all table master4"},
		{RouteQuery{Neighbor: "2001:db8::1"}, "show route protocol bgp_2001_db8__1 table master4 count"},
		{RouteQuery{Neighbor: "fe80::1%eth0"}, "show route protocol bgp_fe80__1_on_eth0 table master4 count"},
		{RouteQuery{Neighbor: "192.0.2.1", View: Advertised}, "show route export bgp_192_0_2_1 table master4 count"},
		{RouteQuery{Neighbor: "192.0.2.1", View: Advertised, Instance: "a"}, "show route export vrf_a__bgp_192_0_2_1 table vrf_a__master4 count"},
		{RouteQuery{For: "192.0.2.1", View: Filtered}, "show route for 192.0.2.1 all filtered table master4"},
		{RouteQuery{Neighbor: "192.0.2.1", View: Filtered, Instance: "a"}, "show route filtered protocol vrf_a__bgp_192_0_2_1 table vrf_a__master4 count"},
		{RouteQuery{Neighbor: "192.0.2.1", Active: true}, "show route primary protocol bgp_192_0_2_1 table master4 count"},
		{RouteQuery{Neighbor: "192.0.2.1", View: Received, For: "10.0.0.1"}, "show route for 10.0.0.1 all import table bgp_192_0_2_1.ipv4"},
		{RouteQuery{Family: Inet6}, "show route table master6 count"},
		{RouteQuery{Family: Inet, Instance: "a"}, "show route table vrf_a__master4 count"},
		{RouteQuery{Family: Inet6, Neighbor: "192.0.2.1", View: Advertised}, "show route export bgp_192_0_2_1 table master6 count"},
		{RouteQuery{Family: Inet, Neighbor: "192.0.2.1", View: Received}, "show route import table bgp_192_0_2_1.ipv4 count"},
		{RouteQuery{Family: Inet6, For: "192.0.2.1"}, ""},
		{RouteQuery{Family: "x"}, ""},
		{RouteQuery{Neighbor: "192.0.2.1", View: Received, Active: true}, ""},
		{RouteQuery{View: Received}, ""},
		{RouteQuery{View: Advertised}, ""},
		{RouteQuery{View: "x; down"}, ""},
		{RouteQuery{For: "x\nconfigure"}, ""},
		{RouteQuery{For: "fe80::1%x\ny"}, ""},
		{RouteQuery{Neighbor: "bogus"}, ""},
		{RouteQuery{After: "x table t"}, ""},
		{RouteQuery{For: "10.0.0.0/8", After: "10.0.0.0/9"}, ""},
	} {
		d, cmds := serve(t, hello, "8001 Network not found\n")
		got, err := d.Routes(context.Background(), tt.q)
		if tt.want == "" {
			if err == nil {
				t.Errorf("%+v accepted", tt.q)
			}
			continue
		}
		if err != nil || len(got.Routes) != 0 {
			t.Errorf("%+v: %+v, %v", tt.q, got, err)
		}
		if c := <-cmds; c != tt.want {
			t.Errorf("%+v: sent %q, want %q", tt.q, c, tt.want)
		}
	}
}

func TestProtocolErrors(t *testing.T) {
	for name, tt := range map[string][2]string{
		"garbage greeting": {"hi\n", ""},
		"garbage code":     {"12x4 hello\n", ""},
		"closed early":     {hello, "0002-Reading\n"},
	} {
		d, _ := serve(t, tt[0], tt[1])
		if err := d.Ping(context.Background()); err == nil {
			t.Error(name)
		}
	}
	d, _ := serve(t, hello, "+async\n0013 up\n")
	if err := d.Ping(context.Background()); err != nil {
		t.Error(err)
	}
}

func TestConfigureReportsRefusalAndGivesUp(t *testing.T) {
	d, _ := serve(t, hello, "0002-Reading\n8002 line 1: syntax error\n")
	var refused *Error
	if err := d.Configure(context.Background(), "x"); !errors.As(err, &refused) || !strings.Contains(err.Error(), "syntax error") {
		t.Errorf("err = %v", err)
	}
	gone := Daemon{Socket: filepath.Join(t.TempDir(), "none"), Config: d.Config, StartTimeout: 150 * time.Millisecond}
	if err := gone.Configure(context.Background(), "x"); err == nil {
		t.Error("no daemon, no error")
	}
	gone.StartTimeout = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := gone.Configure(ctx, "x"); err == nil {
		t.Error("cancelled, no error")
	}
	gone.Config = "/nonexistent/bird.conf"
	if gone.Configure(ctx, "x") == nil || gone.Check(ctx, "x") == nil {
		t.Error("unwritable, no error")
	}
}

// TestConfigureWaits: the next configuration is sent once the daemon is done with the last one.
func TestConfigureWaits(t *testing.T) {
	d := Daemon{Socket: filepath.Join(t.TempDir(), "ctl"), Config: filepath.Join(t.TempDir(), "bird.conf")}
	l, err := net.Listen("unix", d.Socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	const done = "0003-Daemon is up and running\n0000 \n"
	var mu sync.Mutex
	var states, cmds []string // the last state stays
	set := func(s ...string) {
		mu.Lock()
		defer mu.Unlock()
		states, cmds = s, nil
	}
	sent := func() string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(cmds, ", ")
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte(hello))
			for r := bufio.NewReader(c); ; {
				cmd, err := r.ReadString('\n')
				if err != nil {
					break
				}
				mu.Lock()
				cmds = append(cmds, strings.TrimSpace(cmd))
				reply := "0002-Reading\n0004 Reconfiguration in progress\n"
				if cmd == "configure status\n" {
					if reply = states[0]; len(states) > 1 {
						states = states[1:]
					}
				}
				mu.Unlock()
				_, _ = c.Write([]byte(reply))
			}
			_ = c.Close()
		}
	}()
	const busy, queued = "0004-Reconfiguration in progress\n0000 \n", "0005-Reconfiguration in progress, next one enqueued\n0000 \n"
	set(queued, busy, done)
	if err := d.Configure(t.Context(), "x"); err != nil {
		t.Error(err)
	}
	if got, want := sent(), "configure status, configure status, configure status, configure"; got != want {
		t.Errorf("sent %q, want %q", got, want)
	}
	set(busy)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := d.Configure(ctx, "x"); err == nil {
		t.Error("always busy, no error")
	}
	if slices.Contains(strings.Split(sent(), ", "), "configure") {
		t.Errorf("sent %q to a daemon that is busy", sent())
	}
}

// TestRealDaemon drives an actual BIRD.
func TestRealDaemon(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("bird is not installed (make test)")
	}
	dir := t.TempDir()
	d := Daemon{Socket: filepath.Join(dir, "ctl"), Config: filepath.Join(dir, "bird.conf"), StartTimeout: 10 * time.Second}
	const base = "router id 1.1.1.1;\nprotocol device {}\n"
	ctx := context.Background()
	if err := d.Check(ctx, base); err != nil {
		t.Fatal(err)
	}
	boot := filepath.Join(dir, "boot.conf")
	d2 := d
	d2.Config = boot
	d2.Socket = filepath.Join(dir, "none")
	d2.StartTimeout = 0
	_ = d2.Configure(ctx, base) // only writes the file
	cmd := exec.Command("bird", "-f", "-c", d.Config, "-s", d.Socket, "-P", filepath.Join(dir, "pid"))
	if err := exec.Command("cp", boot, d.Config).Run(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	n := netip.MustParseAddr("192.0.2.1")
	conf := base + "protocol static static4 { ipv4; route 10.0.0.0/8 blackhole; }\n" +
		"protocol bgp " + ProtocolName("", n) + " { disabled; local as 65000; neighbor 192.0.2.1 as 65001; ipv4 { import none; export none; }; }\n"
	if err := d.Configure(ctx, conf); err != nil {
		t.Fatal(err)
	}
	if err := d.Ping(ctx); err != nil {
		t.Error(err)
	}
	var s []*Session
	for range 50 { // reconfiguration is asynchronous
		if s, _ = d.Sessions(ctx); len(s) == 1 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(s) != 1 || s[0].Neighbor != "192.0.2.1" || s[0].PeerAS != 65001 || s[0].State != "Down" {
		t.Errorf("sessions: %+v", s)
	}
	r, err := d.Routes(ctx, RouteQuery{For: "10.1.2.3"})
	if err != nil || len(r.Routes) != 1 || r.Routes[0].Type != "discard" || r.Routes[0].Protocol != "static" {
		t.Errorf("routes: %+v, %v", r, err)
	}
	if r, err = d.Routes(ctx, RouteQuery{For: "99.1.2.3"}); err != nil || len(r.Routes) != 0 {
		t.Errorf("no route: %+v, %v", r, err)
	}
}

func TestClear(t *testing.T) {
	for _, tt := range []struct {
		neighbor, reply string
		soft            bool
		cmd, err        string
	}{
		{"192.0.2.1", "0009-bgp_192_0_2_1: restarted\n0000 \n", false, "restart bgp_192_0_2_1", ""},
		{"2001:db8::1", "0015-bgp_2001_db8__1: reloading\n0000 \n", true, "reload bgp bgp_2001_db8__1", ""},
		{"192.0.2.1", "8006-x: not reloading, not up\n0000 \n", true, "reload bgp bgp_192_0_2_1", "no neighbor"},
		{"192.0.2.1", "0006-x: not reloading, route refresh unavailable\n0000 \n", true, "reload bgp bgp_192_0_2_1", "route refresh unavailable"},
		{"192.0.2.9", "9001 syntax error, unexpected CF_SYM_UNDEFINED\n", false, "restart bgp_192_0_2_9", "no neighbor 192.0.2.9"},
	} {
		d, cmds := serve(t, hello, tt.reply)
		err := d.Clear(context.Background(), "", tt.neighbor, tt.soft)
		if c := <-cmds; c != tt.cmd {
			t.Errorf("sent %q, want %q", c, tt.cmd)
		}
		if tt.err == "" && err != nil || tt.err != "" && (!errors.Is(err, ErrQuery) || !strings.Contains(err.Error(), tt.err)) {
			t.Errorf("%s: err = %v", tt.cmd, err)
		}
	}
	if err := (Daemon{}).Clear(context.Background(), "", "x; down", false); !errors.Is(err, ErrQuery) {
		t.Errorf("err = %v", err)
	}
}

func TestSummary(t *testing.T) {
	channel := func(table, routes string) string {
		return "   Channel ipv4\n     State:          UP\n     Table:          " + table + "\n     Routes:         " + routes + "\n"
	}
	d, _ := serve(t, hello, "2002-Name Proto\n1002-bgp_a BGP --- up x Established\n1006-  Created: x\n"+channel("master4", "5 imported, 1 filtered, 4 exported, 2 preferred")+
		"1002-static4 Static master4 up x\n1006-  Created: x\n"+channel("master4", "3 imported, 0 exported, 3 preferred")+
		"1002-kernel4 Kernel master4 up x\n1006-  Created: x\n"+channel("master4", "0 imported, 4 exported, 0 preferred")+
		"1002-x BGP --- up x Established\n1006-  Created: x\n"+channel("vrf_a_mb__master6", "1 imported, 0 exported, 1 preferred")+
		"1002-ra_eth1 RAdv ra_none up x\n1006-  Created: x\n"+channel(EmptyTable, "0 imported, 0 exported, 0 preferred")+
		"1018-BIRD memory usage\n Total:             1.5 MB   512.0 kB\n0000 \n")
	got, err := d.Summary(context.Background())
	want := Summary{Tables: []*Table{{"", "inet", 5, 8, 4}, {"a-b", "inet6", 1, 1, 0}}, Memory: 2 << 20}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, %v", got, err)
	}
}

// TestDynamicNeighbor has a real neighbor connect to a listening range.
func TestDynamicNeighbor(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	name := RangeName("", netip.MustParsePrefix("127.0.0.0/8"))
	d := start(t, `router id 1.1.1.1; protocol device {} protocol bgp `+name+` { local 127.0.0.1 port 17901 as 65001;
  neighbor range 127.0.0.0/8 external; multihop; dynamic name "`+name+`_"; ipv4 { import keep filtered on; import filter { if net = 11.0.0.0/8 then reject; bgp_local_pref = 777; accept; }; export all; }; }
protocol static { ipv4; route 12.0.0.0/8 blackhole; }`)
	other := start(t, `router id 2.2.2.2; protocol device {} protocol static { ipv4; route 10.0.0.0/8 blackhole; route 11.0.0.0/8 blackhole; }
protocol bgp b { local 127.0.0.2 port 17902 as 65002; neighbor 127.0.0.1 port 17901 as 65001; multihop; connect delay time 1; connect retry time 1; error wait time 1, 1; ipv4 { import none; export all; }; }`)
	ctx := context.Background()
	routes := func() []*Route {
		for range 100 {
			if r, err := d.Routes(ctx, RouteQuery{Neighbor: "127.0.0.2"}); err == nil && len(r.Routes) > 0 {
				return r.Routes
			}
			time.Sleep(100 * time.Millisecond)
		}
		return nil
	}
	if r := routes(); len(r) != 1 || r[0].Prefix != "10.0.0.0/8" {
		t.Fatalf("routes: %+v", r)
	}
	for view, want := range map[string]string{Filtered: "11.0.0.0/8", Advertised: "12.0.0.0/8"} {
		if r, err := d.Routes(ctx, RouteQuery{Neighbor: "127.0.0.2", View: view}); err != nil || len(r.Routes) != 1 || r.Routes[0].Prefix != want {
			t.Errorf("%s: %+v, %v, want %s", view, r, err, want)
		}
	}
	for _, view := range []string{"", Filtered, Advertised, Received} {
		if r, err := d.Routes(ctx, RouteQuery{Neighbor: "127.0.0.2", View: view, Family: Inet6}); err != nil || len(r.Routes) != 0 {
			t.Errorf("%q, only IPv6: %+v, %v", view, r, err)
		}
		if r, err := d.Routes(ctx, RouteQuery{Neighbor: "127.0.0.2", View: view, Family: Inet}); err != nil || len(r.Routes) == 0 {
			t.Errorf("%q, only IPv4: %+v, %v", view, r, err)
		}
	}
	// What the policy rejected and changed is as it came. There is no IPv6.
	p, err := d.Routes(ctx, RouteQuery{Neighbor: "127.0.0.2", View: Received})
	r := p.Routes
	if err != nil || p.Truncated || p.Total != 2 || len(r) != 2 || r[0].Prefix != "10.0.0.0/8" || r[1].Prefix != "11.0.0.0/8" || r[0].LocalPref != "100" || r[0].Type != "unicast" || !slices.Equal(r[0].NextHops, []string{"127.0.0.2"}) {
		t.Errorf("received: %+v, %v", p, err)
	}
	if r, err := d.Routes(ctx, RouteQuery{Neighbor: "127.0.0.2", View: Received, Limit: 1}); err != nil || !r.Truncated || len(r.Routes) != 1 {
		t.Errorf("received, limited: %+v, %v", r, err)
	}
	if r, err := d.Routes(ctx, RouteQuery{Neighbor: "127.0.0.2", View: Received, For: "11.1.2.3"}); err != nil || len(r.Routes) != 1 || r.Routes[0].Prefix != "11.0.0.0/8" {
		t.Errorf("received, for an address: %+v, %v", r, err)
	}
	if r, err := d.Routes(ctx, RouteQuery{Neighbor: "127.0.0.2", Active: true}); err != nil || len(r.Routes) != 1 || r.Routes[0].LocalPref != "777" {
		t.Errorf("active: %+v, %v", r, err)
	}
	if _, err := other.Routes(ctx, RouteQuery{Neighbor: "127.0.0.1", View: Received}); !errors.Is(err, ErrNotKept) {
		t.Errorf("received, but not kept: %v", err)
	}
	if _, err := d.Routes(ctx, RouteQuery{Neighbor: "127.0.0.3", View: Advertised}); !errors.Is(err, ErrQuery) || !strings.Contains(err.Error(), "127.0.0.3") {
		t.Errorf("routes of an unknown neighbor: %v", err)
	}
	if err := d.Clear(ctx, "", "127.0.0.2", true); err != nil {
		t.Errorf("soft clear: %v", err)
	}
	if err := d.Clear(ctx, "", "127.0.0.2", false); err != nil {
		t.Errorf("clear: %v", err)
	}
	if err := d.Clear(ctx, "", "127.0.0.3", false); !errors.Is(err, ErrQuery) {
		t.Errorf("unknown neighbor: %v", err)
	}
}

// start runs an actual BIRD.
func start(t *testing.T, conf string) Daemon {
	t.Helper()
	dir := t.TempDir()
	d := Daemon{Socket: filepath.Join(dir, "ctl"), Config: filepath.Join(dir, "bird.conf")}
	_ = d.Configure(context.Background(), conf) // only writes the file
	cmd := exec.Command("bird", "-f", "-c", d.Config, "-s", d.Socket, "-P", filepath.Join(dir, "pid"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return d
}

func TestRouterAdvertisementState(t *testing.T) {
	testutil.RequireNamespace(t)
	for _, args := range []string{"link add ra9 type dummy", "link set ra9 up", "addr add 2001:db8:9::1/64 dev ra9"} {
		if out, err := exec.Command("ip", strings.Fields(args)...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v %s", args, err, out)
		}
	}
	defer func() { _ = exec.Command("ip", "link", "del", "ra9").Run() }()
	const conf = "router id 1.1.1.1;\ntimeformat protocol \"%FT%TZ\";\nprotocol device {}\n"
	d := start(t, conf+"protocol radv ra_ra9 { interface \"ra9\" { max ra interval 30; default lifetime 90; }; }\n")
	var l []Advertisement
	var err error
	for range 100 {
		if l, err = d.Advertisements(t.Context()); err == nil && len(l) == 1 && l[0].Sent != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil || len(l) != 1 || l[0].Interface != "ra9" || l[0].Lifetime != 90 || l[0].Sent == "" || l[0].Next <= 0 || l[0].Next > 30 {
		t.Errorf("%+v, %v", l, err)
	}
	if err := d.Configure(t.Context(), conf); err != nil {
		t.Fatal(err)
	}
	for range 100 { // the protocol says goodbye first
		if l, err = d.Advertisements(t.Context()); err == nil && len(l) == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("without any: %+v, %v", l, err)
}

// bmpMessages counts the messages of a BMP session by type. Reports about
// routes are told apart by whether policies were applied to them.
func bmpMessages(r io.Reader, count func(kind string)) {
	h := make([]byte, 6)
	for {
		if _, err := io.ReadFull(r, h); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(h[1:])-6)
		if _, err := io.ReadFull(r, body); err != nil {
			return
		}
		kind := map[byte]string{0: "routes before", 3: "peer up", 4: "hello"}[h[5]]
		if h[5] == 0 && body[1]&0x40 != 0 {
			kind = "routes after"
		}
		count(kind)
	}
}

// TestBMP has a real BIRD report the routes of a neighbor to a collector.
func TestBMP(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	listen := func(address string) (net.Listener, int) {
		l, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l, l.Addr().(*net.TCPAddr).Port
	}
	neighbor, neighborPort := listen("127.0.0.2:0")
	go feed.Table{AS: 65002, IPv4: 100, IPv6: 50, Paths: 10, Seed: 1, Router: [4]byte{127, 0, 0, 2}}.Serve(neighbor)
	collector, collectorPort := listen("127.0.0.1:0")
	var mu sync.Mutex
	seen := map[string]int{}
	go func() {
		for {
			c, err := collector.Accept()
			if err != nil {
				return
			}
			bmpMessages(c, func(kind string) { mu.Lock(); seen[kind]++; mu.Unlock() })
		}
	}()
	d := start(t, fmt.Sprintf(`router id 1.1.1.1; protocol device {}
protocol bmp bmp_x { description "x"; vrf default; station address ip 127.0.0.1 port %d; monitoring rib in pre_policy; monitoring rib in post_policy; }
protocol bgp b { local 127.0.0.1 port 17905 as 65001; neighbor 127.0.0.2 port %d as 65002; multihop; connect delay time 1; ipv4 { import table on; import all; export none; }; ipv6 { import table on; import all; export none; }; }`,
		collectorPort, neighborPort))
	complete := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return seen["hello"] > 0 && seen["peer up"] > 0 && seen["routes before"] > 0 && seen["routes after"] > 0
	}
	for i := 0; i < 200 && !complete(); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if !complete() {
		mu.Lock()
		t.Errorf("the collector got %v", seen)
		mu.Unlock()
	}
	l, err := d.Connections(context.Background())
	if err != nil || len(l) != 1 || l[0].Kind != BMP || l[0].Name != "x" || !l[0].Up {
		t.Errorf("connections %+v, %v", l, err)
		for _, x := range l {
			t.Logf("%+v", x)
		}
	}
}

// TestNeighborIsNoCommand: the interface of a link-local address goes into commands
// for BIRD, which end with the line, and Go accepts any text there.
func TestNeighborIsNoCommand(t *testing.T) {
	d := Daemon{Socket: filepath.Join(t.TempDir(), "none")} // nothing may get that far
	for _, neighbor := range []string{"fe80::9%zz\ndisable static1\n", "fe80::9%eth0 all", "fe80::9%eth0\r", "fe80::9%\"", "fe80::9%eth0;", "fe80::9%eth0123456789012"} {
		for _, view := range []string{"", Received, Advertised, Filtered} {
			if _, err := d.Routes(t.Context(), RouteQuery{Neighbor: neighbor, View: view}); !errors.Is(err, ErrQuery) {
				t.Errorf("routes %q of %q: %v", view, neighbor, err)
			}
		}
		if err := d.Clear(t.Context(), "", neighbor, false); !errors.Is(err, ErrQuery) {
			t.Errorf("clear %q: %v", neighbor, err)
		}
	}
	for _, instance := range []string{"red__static4 #", "red\ndisable all\n", "red;"} {
		if err := d.Clear(t.Context(), instance, "192.0.2.1", false); !errors.Is(err, ErrQuery) {
			t.Errorf("clear in %q: %v", instance, err)
		}
		if _, err := d.Routes(t.Context(), RouteQuery{Instance: instance}); !errors.Is(err, ErrQuery) {
			t.Errorf("routes in %q: %v", instance, err)
		}
	}
	for _, neighbor := range []string{"fe80::9%eth0", "fe80::9%eth1.1050", "fe80::9%wg4242420207", "192.0.2.1"} {
		if _, err := d.Routes(t.Context(), RouteQuery{Neighbor: neighbor}); err == nil || errors.Is(err, ErrQuery) {
			t.Errorf("%q is refused: %v", neighbor, err)
		}
	}
	if err := d.command(t.Context(), "show status\ndisable all", func(line) bool { return true }); !errors.Is(err, ErrQuery) {
		t.Errorf("two lines: %v", err)
	}
}

func TestSize(t *testing.T) {
	for in, want := range map[string]uint64{"0 B (limit 1024 MB)": 0, "8192 B (limit 64.0 MB)": 8192, "12.5 kB (limit 1024 MB)": 12800, "1.00 GB": 1 << 30, "": 0, "x": 0} {
		if got := size(in); got != want {
			t.Errorf("%q: %d, want %d", in, got, want)
		}
	}
}
