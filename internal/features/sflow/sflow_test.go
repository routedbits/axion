package sflow

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/sflow"
	"github.com/routedbits/axion/internal/testutil"
)

func parse(t *testing.T, text string) *config.Node {
	t.Helper()
	return testutil.Config(t, slices.Concat((&Feature{}).Schema(), interfaces.Feature{}.Schema()), text)
}

const example = `interfaces { eth58; eth59; } telemetry { sflow {
  collector a { address 192.0.2.50; } collector b { address 2001:db8::50; port 9995; routing-instance mgmt; }
  interface eth58 { direction incoming; sample-rate 100; } interface eth59; sample-rate 2000; counter-interval 10; agent-address 192.0.2.1; } }`

func TestValidate(t *testing.T) {
	validate := func(text string) []error { return (&Feature{}).Validate(parse(t, text)) }
	testutil.WantErrors(t, validate(example))
	testutil.WantErrors(t, validate("interfaces { eth0; }"))
	testutil.WantErrors(t, validate("telemetry { sflow { sample-rate 10; } }"), "needs at least one collector", "needs at least one interface")
	testutil.WantErrors(t, validate(`telemetry { sflow { collector a { address 224.0.0.1; } collector b { address 192.0.2.1; } collector c { address 192.0.2.2; }
  collector d { address 192.0.2.3; } collector e { address fe80::1; } interface eth0; agent-address 127.0.0.1; } }`),
		"at most 4 collectors", "collector a: 224.0.0.1", "collector e: fe80::1", "agent-address 127.0.0.1", "interface eth0: the interface is not configured")
}

func TestApply(t *testing.T) {
	testutil.RequireNamespace(t)
	if _, err := os.Stat("/sys/module/nfnetlink_log"); err != nil {
		t.Skip("the kernel has not loaded nfnetlink_log")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	add := func() {
		t.Helper()
		check(netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "eth58"}, PeerName: "eth59"}))
	}
	remove := func() { _ = netif.Kernel{}.Delete("eth58") }
	add()
	t.Cleanup(remove)
	var got sflow.Options
	f := New(netif.Kernel{}.Links, nft.Exec, func(o sflow.Options) { got = o })
	t.Cleanup(func() { _ = f.Apply(context.Background(), parse(t, "")) })
	rules := func() string {
		t.Helper()
		out, err := nft.Exec(t.Context(), "", "list", "tables")
		check(err)
		if !strings.Contains(string(out), "axion_sflow\n") {
			return ""
		}
		s, err := f.table.List(t.Context())
		check(err)
		return s
	}
	apply := func(text string) {
		t.Helper()
		c := parse(t, text)
		check(f.Check(t.Context(), c))
		check(f.Apply(t.Context(), c))
	}
	apply("")
	if s := rules(); s != "" {
		t.Errorf("without configuration: %s", s)
	}
	for _, again := range []string{"first", "without a change", "after the interfaces were removed and added"} {
		if strings.HasPrefix(again, "after") {
			remove()
			add()
		}
		apply(example)
		s := rules()
		if strings.Count(s, "chain ") != 3 || strings.Contains(s, "egress_eth58") || !strings.Contains(s, `device "eth58" priority -500`) ||
			!strings.Contains(s, "numgen random mod 100 != 0 accept") || strings.Count(s, `"eth59 2000 `) != 18 {
			t.Errorf("%s: %s", again, s)
		}
	}
	if got.Interval != 10*time.Second || got.Agent.String() != "192.0.2.1" || got.Interfaces["eth58"] != 100 || got.Interfaces["eth59"] != 2000 ||
		!slices.Equal(got.Collectors, []sflow.Collector{{Name: "a", Address: netip.MustParseAddrPort("192.0.2.50:6343")}, {Name: "b", Address: netip.MustParseAddrPort("[2001:db8::50]:9995"), Instance: "mgmt"}}) {
		t.Errorf("options: %+v", got)
	}
	// An interface that is not there yet does not stop the others.
	apply(strings.ReplaceAll(example, "eth59", "eth60"))
	if s := rules(); strings.Count(s, "chain ") != 1 {
		t.Errorf("one is missing: %s", s)
	}
	// Another daemon does not know what was there.
	f = New(netif.Kernel{}.Links, nft.Exec, func(o sflow.Options) { got = o })
	apply("")
	if s := rules(); s != "" || len(got.Collectors) > 0 {
		t.Errorf("after it was removed: %s %+v", s, got)
	}
}

func TestErrors(t *testing.T) {
	broken := errors.New("broken")
	run := func(context.Context, string, ...string) ([]byte, error) { return nil, broken }
	configured := 0
	f := New(func() ([]netif.Link, error) { return []netif.Link{{Name: "eth58"}}, nil }, run, func(sflow.Options) { configured++ })
	// Without sFlow, nobody needs a kernel that can do it.
	old := New(nil, func(_ context.Context, rules string, _ ...string) ([]byte, error) {
		if rules != "" {
			return nil, broken
		}
		return []byte("table inet axion\n"), nil
	}, func(sflow.Options) {})
	if err := old.Apply(t.Context(), parse(t, "")); err != nil {
		t.Errorf("without sFlow: %v", err)
	}
	c := parse(t, example)
	if err := f.Check(t.Context(), c); !errors.Is(err, broken) {
		t.Errorf("check: %v", err)
	}
	if err := f.Apply(t.Context(), c); !errors.Is(err, broken) || configured != 1 {
		t.Errorf("apply: %v", err)
	}
}

func TestCounters(t *testing.T) {
	l, err := Counters(func() ([]netif.Link, error) {
		return []netif.Link{{Name: "eth0", Index: 2, MAC: "02:00:00:00:00:01", Up: true, Counters: netif.Counters{RxPackets: 10, Multicast: 3, TxErrors: 4}, Hardware: &netif.Hardware{LinkMode: netif.LinkMode{Speed: 100000, Duplex: "full"}}},
			{Name: "wg0", Index: 3, Counters: netif.Counters{RxPackets: 1, Multicast: 3}}}, nil
	})
	if err != nil || len(l) != 2 || l[0].Speed != 1e11 || !l[0].FullDuplex || !l[0].Ethernet || l[0].InPackets != 7 || l[0].OutErr != 4 || l[1].Ethernet || l[1].InPackets != 0 {
		t.Errorf("%+v %v", l, err)
	}
}
