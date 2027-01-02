package routing

import (
	"context"
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/gateway"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/probe"
	"github.com/routedbits/axion/internal/relay"
	"github.com/routedbits/axion/internal/testutil"
)

// TestBackupRoutes unplugs one cable after the other.
func TestBackupRoutes(t *testing.T) {
	ip := cables(t)
	d := run(t, Render(parse(t, `routing-options { static {
  0.0.0.0/0 { next-hop 10.77.1.2; backup 1 { next-hop 10.77.2.2; } backup 2 { discard; } }
  ::/0 { next-hop fe80::1; interface eth90; backup 1 { interface eth91; } backup 4 { reject; } }
  203.0.113.0/24 { backup 3 { next-hop 10.77.2.2; } }
} }`)))
	active(t, d, "unicast 10.77.1.2 on eth90", "unicast fe80::1 on eth90")
	ip("link set eth90far down")
	active(t, d, "unicast 10.77.2.2 on eth91", "unicast dev eth91")
	ip("link set eth91far down")
	active(t, d, "blackhole", "unreachable")
	ip("link set eth91far up")
	active(t, d, "unicast 10.77.2.2 on eth91", "unicast dev eth91")
	ip("link set eth90far up")
	active(t, d, "unicast 10.77.1.2 on eth90", "unicast fe80::1 on eth90")
}

// TestLinksAfterCommit: routes follow the links also after another commit, whether it changes
// them or not.
func TestLinksAfterCommit(t *testing.T) {
	ip := cables(t)
	const routes = `routing-options { static {
  0.0.0.0/0 { next-hop 10.77.1.2; backup 1 { next-hop 10.77.2.2; } }
  ::/0 { next-hop 2001:db8:77:1::2; backup 1 { interface eth91; } }
  %s
} }`
	d := run(t, Render(parse(t, fmt.Sprintf(routes, ""))))
	const first4, second4 = "unicast 10.77.1.2 on eth90", "unicast 10.77.2.2 on eth91"
	const first6, second6 = "unicast 2001:db8:77:1::2 on eth90", "unicast dev eth91"
	active(t, d, first4, first6)
	for _, more := range []string{"", "203.0.113.0/24 { next-hop 10.77.1.2; } 192.0.2.0/24 { next-hop 10.77.2.2; }", "192.0.2.0/24 { next-hop 10.77.2.2; }"} {
		if err := (onlyBIRD{d}).Configure(t.Context(), Render(parse(t, fmt.Sprintf(routes, more)))); err != nil {
			t.Fatal(err)
		}
		ip("link set eth90far down")
		active(t, d, second4, second6)
		ip("link set eth90far up")
		active(t, d, first4, first6)
	}
}

// cables makes eth90 and eth91, whose far ends are eth90far and eth91far. It
// returns a function that runs ip.
func cables(t *testing.T) func(args string) {
	t.Helper()
	testutil.RequireNamespace(t)
	ip := func(args string) {
		t.Helper()
		if out, err := exec.Command("ip", strings.Fields(args)...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %s", args, out)
		}
	}
	for _, l := range []struct{ name, net string }{{"eth90", "1"}, {"eth91", "2"}} {
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: l.name}, PeerName: l.name + "far"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = netif.Kernel{}.Delete(l.name) })
		ip("addr add 10.77." + l.net + ".1/24 dev " + l.name)
		ip("addr add 2001:db8:77:" + l.net + "::1/64 dev " + l.name)
		ip("link set " + l.name + " up")
		ip("link set " + l.name + "far up")
	}
	return ip
}

// active waits until these are the default routes in use.
func active(t *testing.T, d bird.Daemon, want4, want6 string) {
	t.Helper()
	var got [2]string
	for range 150 {
		for i, p := range []string{"0.0.0.0/0", "::/0"} {
			l, _ := d.Routes(context.Background(), bird.RouteQuery{For: p, Limit: 10}) // BIRD may be starting
			got[i] = ""
			for _, r := range l.Routes {
				if r.Active {
					got[i] = strings.TrimSpace(r.Type + " " + strings.Join(r.NextHops, " "))
				}
			}
		}
		if got == [2]string{want4, want6} {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("got %q, want %q and %q", got, want4, want6)
}

// TestCheckedGateways has gateways that stop answering while their links stay
// up.
func TestCheckedGateways(t *testing.T) {
	cables(t)
	var silent sync.Map // addresses that do not answer
	gateways := gateway.New(slog.New(slog.DiscardHandler))
	gateways.Probe = func(ctx context.Context, o probe.Options, emit func(probe.Result) error) error {
		for ctx.Err() == nil {
			kind := probe.Reply
			if _, no := silent.Load(o.Target.String()); no {
				kind = probe.Timeout
			}
			_ = emit(probe.Result{Kind: kind})
			time.Sleep(20 * time.Millisecond)
		}
		return nil
	}
	c := parse(t, `routing-options { static {
  0.0.0.0/0 { next-hop 10.77.1.2; check { enable; } backup 1 { next-hop 10.77.2.2; check { enable; } } }
  ::/0 { next-hop [ 2001:db8:77:1::2 2001:db8:77:2::2 ]; check { enable; } backup 1 { interface eth91; } }
} }`)
	d := run(t, Render(c))
	const first4, second4 = "unicast 10.77.1.2 on eth90", "unicast 10.77.2.2 on eth91"
	const first6, second6, backup6 = "unicast 2001:db8:77:1::2 on eth90", "unicast 2001:db8:77:2::2 on eth91", "unicast dev eth91"
	both6 := first6 + " weight 1 2001:db8:77:2::2 on eth91 weight 1"
	active(t, d, first4, both6)
	f := Feature{Daemon: onlyBIRD{d}, SetStations: func([]relay.Target) {}, Gateways: gateways}
	gateways.Changed = func(ctx context.Context) error { return f.Apply(ctx, c) }
	if err := f.Apply(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	go gateways.Run(t.Context())

	silent.Store("10.77.1.2", true)
	silent.Store("2001:db8:77:1::2", true)
	active(t, d, second4, second6) // the other of two next hops goes on
	silent.Store("10.77.2.2", true)
	silent.Store("2001:db8:77:2::2", true)
	active(t, d, first4, backup6) // nobody answers: the first one is as good as any
	silent.Delete("10.77.2.2")
	active(t, d, second4, backup6)
	silent.Clear()
	active(t, d, first4, both6)
}

// onlyBIRD leaves out the kernel, like run.
type onlyBIRD struct{ bird.Daemon }

func (o onlyBIRD) Configure(ctx context.Context, conf string) error {
	return o.Daemon.Configure(ctx, withoutKernel(conf))
}
