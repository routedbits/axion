// Package sflow configures which packets are sampled, and who receives the samples.
package sflow

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/sflow"
	"github.com/routedbits/axion/internal/vrf"
)

const (
	defaultPort     = 6343
	defaultRate     = 1000
	defaultInterval = 30 // seconds
	maxCollectors   = 4

	// The firewall may pass packets of known connections on at once. This is earlier.
	priority = -500
)

// rates begin where samples that are sampled themselves, on their way to several collectors
// through several interfaces, cannot become more and more.
var rates = schema.Uint(10, 1e6)

// Feature implements engine.Feature.
type Feature struct {
	links     func() ([]netif.Link, error)
	configure func(sflow.Options)
	table     nft.Table
	run       nft.Run
	// clean means that there is no table.
	clean bool
}

// New returns the feature.
func New(links func() ([]netif.Link, error), run nft.Run, configure func(sflow.Options)) *Feature {
	return &Feature{links: links, configure: configure, run: run, table: nft.Table{Run: run, Name: "netdev axion_sflow"}}
}

// Name implements engine.Feature.
func (*Feature) Name() string { return "sflow" }

// Schema implements engine.Feature.
func (*Feature) Schema() []*schema.Node {
	address := schema.NewLeaf("address", "IPv4 or IPv6 address of the collector", schema.Address)
	address.Required = true
	return []*schema.Node{schema.NewContainer("telemetry", "Logs and metrics",
		schema.NewContainer("sflow", "Who uses the bandwidth: samples of the traffic for collectors, with sFlow version 5. They are not encrypted",
			schema.NewList("collector", "Receives the samples", schema.Name,
				address,
				schema.NewLeaf("port", fmt.Sprintf("UDP port (default: %d)", defaultPort), schema.Uint(1, 65535)),
				vrf.Selector()),
			schema.NewList("interface", "Interface whose traffic is sampled, of IPv4, IPv6 and all routing instances", interfaces.NameType,
				schema.NewLeaf("direction", "Which packets: those that arrive, those that leave, or both (default)", schema.Enum("incoming", "outgoing", "both")),
				schema.NewLeaf("sample-rate", "One of how many packets. Default: that of sflow", rates)),
			schema.NewLeaf("sample-rate", fmt.Sprintf("One of how many packets (default: %d)", defaultRate), rates),
			schema.NewLeaf("counter-interval", fmt.Sprintf("Seconds between the counters of the interfaces (default: %d)", defaultInterval), schema.Uint(5, 3600)),
			schema.NewLeaf("agent-address", "Address by which collectors know this router (default: that of the first connection to a collector)", schema.Address)))}
}

// Validate implements engine.Feature.
func (*Feature) Validate(c *config.Node) []error {
	n := c.Get("telemetry", "sflow")
	if n == nil {
		return nil
	}
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf("telemetry sflow"+format, a...)) }
	collectors := n.Entries("collector")
	switch {
	case len(collectors) == 0:
		fail(": needs at least one collector")
	case len(collectors) > maxCollectors:
		fail(": at most %d collectors", maxCollectors)
	}
	for _, x := range collectors {
		if a, err := netip.ParseAddr(x.Str("address")); err == nil && !host(a) {
			fail(" collector %s: %s is not the address of a host", x.Key, a)
		}
	}
	if a, err := netip.ParseAddr(n.Str("agent-address")); err == nil && (!host(a) || a.IsLoopback()) {
		fail(" agent-address %s: cannot be the address of a router", a)
	}
	if len(n.Entries("interface")) == 0 {
		fail(": needs at least one interface")
	}
	for _, i := range n.Entries("interface") {
		if interfaces.Find(c, i.Key) == nil {
			fail(" interface %s: the interface is not configured", i.Key)
		}
	}
	return errs
}

// host tells whether an address can be that of one machine that can be reached from elsewhere.
func host(a netip.Addr) bool {
	return !a.IsUnspecified() && !a.IsMulticast() && !a.IsLinkLocalUnicast() && a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// Check implements engine.Feature.
func (f *Feature) Check(ctx context.Context, c *config.Node) error {
	if c.Get("telemetry", "sflow") == nil {
		return nil
	}
	links, err := f.links()
	if err != nil {
		return err
	}
	if err := f.table.Check(ctx, render(c, links)); err != nil {
		return fmt.Errorf("telemetry sflow: %w", err)
	}
	return nil
}

// Apply implements engine.Feature.
func (f *Feature) Apply(ctx context.Context, c *config.Node) error {
	rules := ""
	if c.Get("telemetry", "sflow") != nil {
		links, err := f.links()
		if err != nil {
			return err
		}
		rules = render(c, links)
	}
	err := f.load(ctx, rules)
	if err != nil {
		err = fmt.Errorf("telemetry sflow: %w", err)
	}
	f.configure(options(c))
	return err
}

// load replaces the rules. Without any, there is no table.
func (f *Feature) load(ctx context.Context, rules string) error {
	if rules != "" {
		f.clean = false
		return f.table.Load(ctx, rules)
	}
	if f.clean {
		return nil
	}
	// A kernel may not know this family at all, which matters to nobody without sFlow.
	tables, err := f.run(ctx, "", "list", "tables")
	if err != nil {
		return err
	}
	if !strings.Contains(string(tables)+"\n", "table "+f.table.Name+"\n") {
		f.clean = true
		return nil
	}
	_, err = f.run(ctx, fmt.Sprintf("table %s\ndelete table %[1]s\n", f.table.Name), "-f", "-")
	f.table, f.clean = nft.Table{Run: f.run, Name: f.table.Name}, err == nil
	return err
}

func rate(n, i *config.Node) int { return i.Int("sample-rate", n.Int("sample-rate", defaultRate)) }

// render makes the rules for interfaces that exist.
func render(c *config.Node, links []netif.Link) string {
	var b strings.Builder
	n := c.Get("telemetry", "sflow")
	for _, i := range n.Entries("interface") {
		at := slices.IndexFunc(links, func(l netif.Link) bool { return l.Name == i.Key })
		if at < 0 {
			continue
		}
		direction := i.Str("direction")
		for _, hook := range []struct{ name, not string }{{"ingress", "outgoing"}, {"egress", "incoming"}} {
			if direction != hook.not {
				// Chains are gone with their device. The number of a new one makes them load again.
				fmt.Fprintf(&b, "\tchain %s_%s { # device %d\n\t\ttype filter hook %[1]s device \"%[2]s\" priority %[4]d; policy accept;\n%[5]s\t}\n",
					hook.name, i.Key, links[at].Index, priority, sflow.Rules(i.Key, rate(n, i)))
			}
		}
	}
	return b.String()
}

func options(c *config.Node) sflow.Options {
	n := c.Get("telemetry", "sflow")
	if n == nil {
		return sflow.Options{}
	}
	o := sflow.Options{Interfaces: map[string]int{}, Interval: time.Duration(n.Int("counter-interval", defaultInterval)) * time.Second}
	o.Agent, _ = netip.ParseAddr(n.Str("agent-address")) // the schema has checked it
	for _, x := range n.Entries("collector") {
		a, _ := netip.ParseAddr(x.Str("address"))
		o.Collectors = append(o.Collectors, sflow.Collector{Name: x.Key, Address: netip.AddrPortFrom(a, uint16(x.Int("port", defaultPort))), Instance: vrf.Selected(x)})
	}
	for _, i := range n.Entries("interface") {
		o.Interfaces[i.Key] = rate(n, i)
	}
	return o
}

// Counters lists those of all interfaces.
func Counters(list func() ([]netif.Link, error)) ([]sflow.Counters, error) {
	links, err := list()
	if err != nil {
		return nil, err
	}
	out := make([]sflow.Counters, 0, len(links))
	for _, l := range links {
		x := sflow.Counters{Name: l.Name, Index: uint32(l.Index), Ethernet: l.MAC != "", Up: l.Up, Carrier: l.Carrier,
			InBytes: l.RxBytes, InPackets: l.RxPackets - min(l.Multicast, l.RxPackets), InMulticast: l.Multicast, InDrops: l.RxDropped, InErrors: l.RxErrors,
			OutBytes: l.TxBytes, OutPackets: l.TxPackets, OutDrops: l.TxDropped, OutErr: l.TxErrors}
		if l.Hardware != nil {
			x.Speed, x.FullDuplex = uint64(l.Hardware.Speed)*1e6, l.Hardware.Duplex == "full"
		}
		out = append(out, x)
	}
	return out, nil
}
