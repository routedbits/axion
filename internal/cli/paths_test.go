package cli

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/probe"
)

func TestPaths(t *testing.T) {
	r := newRig(t)
	want := `Flows to 192.0.2.9 with TCP port 443
Flow  Source port  Sent  Lost   Loss   Avg  Best  Worst  Jitter
   1        40001    20     0   0.0%  12.0  12.0   12.0     0.0
   2        40002    20     5  25.0%  12.0  12.0   12.0     0.0
   3        40003    20     0   0.0%  12.0  12.0   12.0     0.0

Hops, with the loss of their flows to 192.0.2.9
Hop  Address       Name               AS     Flows  Lossy  Sent  Lost  Loss
`
	out := r.run("mtr 192.0.2.9 paths 3 port 443 count 20 interval 1.5")
	if !strings.HasPrefix(strings.ReplaceAll(out, " \n", "\n"), want[:strings.Index(want, "Hop  ")]) {
		t.Errorf("got:\n%s", out)
	}
	r.contains(out, "198.51.100.1", "198.51.100.2", "no answer")
	if r.Probed.Paths != 3 || r.Probed.Port != 443 || r.Probed.Count != 20 {
		t.Errorf("options %+v", r.Probed)
	}
	var data struct {
		Port    int
		Reached bool
		Flows   []struct {
			Loss *float64 `json:"loss_percent"`
			Hops []*string
		}
		Hops []struct {
			Hop   int
			Flows []int
			Loss  *float64 `json:"loss_percent"`
		}
	}
	read := func(line string, hops int) {
		t.Helper()
		data.Flows, data.Hops = nil, nil
		if err := json.Unmarshal([]byte(r.run(line+" | display json")), &data); err != nil || len(data.Flows) != 3 || len(data.Hops) != hops {
			t.Fatalf("%v: %+v", err, data)
		}
	}
	read("mtr 192.0.2.9 paths 3 count 20", 4)
	if f := data.Flows[1]; data.Port != 443 || !data.Reached || *f.Loss != 25 || len(f.Hops) != 3 || *f.Hops[1] != "198.51.100.2" || f.Hops[2] != nil {
		t.Errorf("got %+v", data)
	}
	if h := data.Hops[2]; h.Hop != 2 || *h.Loss != 25 || len(h.Flows) != 1 || h.Flows[0] != 2 {
		t.Errorf("got %+v", h)
	}

	// Without an answer, nothing is known about loss.
	out = r.run("mtr 192.0.2.250 paths 3 count 20")
	r.contains(out, "192.0.2.250 has not answered any of 60 packets with TCP port 443.\n\nHops\n", "198.51.100.2")
	if strings.Contains(out, "%") || strings.Contains(out, "Los") {
		t.Errorf("got:\n%s", out)
	}
	read("mtr 192.0.2.250 paths 3 count 20", 3)
	if data.Reached || data.Flows[0].Loss != nil || data.Hops[0].Loss != nil {
		t.Errorf("got %+v", data)
	}

	for line, want := range map[string]string{
		"mtr x port 443": "port needs paths", "mtr x paths 33": "from 2 to 32", "mtr x paths 2 port 0": "from 1 to 65535",
		"mtr x paths 2 size 100": "cannot be combined with size", "mtr x paths 2 count 1001": "from 1 to 1000",
		"mtr 192.0.2.9 paths 32 interval 0.9": "at least 1s with several paths", "traceroute x paths 2": "unexpected",
	} {
		r.fails(line, want)
	}
}

// TestPathsOnTerminal: the display ends by itself, and its last state stays.
func TestPathsOnTerminal(t *testing.T) {
	c, leave := session(t)
	c.press(t, "mtr 192.0.2.9 paths 2 count 4\r")
	c.waitFor(t, "\x1b[?1049l")
	c.waitFor(t, "root@r1> ")
	if i := strings.LastIndex(c.text(), "1049l"); !strings.Contains(c.text()[max(i, 0):], "25.0%") {
		t.Errorf("got:\n%s", c.text())
	}
	leave()
}

// TestPathsWidth: the longest addresses and numbers fit on 80 columns.
func TestPathsWidth(t *testing.T) {
	target := netip.MustParseAddr(longAddress)
	a, b := target.Prev(), target.Next()
	for _, kind := range []string{probe.Reply, probe.Timeout, probe.Unreachable} {
		p := &flows{hosts: map[netip.Addr]api.Host{a: {Address: a, Name: longName, AS: "4200000001"}}, target: longAddress, request: api.ProbeRequest{Port: 65535}}
		for flow := 1; flow <= probe.MaxPaths; flow++ {
			p.flows.Add(probe.Result{Flow: flow, SourcePort: 65535, Hop: 1, Kind: probe.Exceeded, From: a})
			p.flows.Add(probe.Result{Flow: flow, SourcePort: 65535, Hop: 2, Kind: probe.Exceeded, From: b})
			for range probe.MaxPathCount {
				r := probe.Result{Flow: flow, SourcePort: 65535, Kind: kind, From: target, RTT: 999.9}
				if kind == probe.Unreachable {
					r.From, r.Detail = b, "address unreachable"
					if flow == 1 {
						r.Kind = probe.Reply
					}
				}
				p.flows.Add(r)
			}
		}
		var out strings.Builder
		terminal := newConsole()
		terminal.columns, terminal.lines = 80, 24
		(&Shell{Out: &out, plain: true, screen: &screen{Terminal: terminal}}).printFlows(p)
		for _, l := range strings.Split(out.String(), "\n") {
			if width(l) > 80 {
				t.Errorf("%s: %d columns: %s", kind, width(l), l)
			}
		}
		if !strings.Contains(out.String(), "  1  "+a.String()) || !strings.Contains(out.String(), "  2  "+b.String()) {
			t.Errorf("an address is cut:\n%s", out.String())
		}
		if kind == probe.Unreachable {
			pipe := strings.Builder{}
			(&Shell{Out: &pipe}).printFlows(p)
			if !strings.Contains(out.String(), " address unreachable") || !strings.Contains(pipe.String(), "  address unreachable from "+b.String()+"\n") {
				t.Errorf("no reason:\n%s\n%s", out.String(), pipe.String())
			}
		}
	}
}
