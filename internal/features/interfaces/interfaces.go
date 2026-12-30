// Package interfaces configures ethernet, dummy and WireGuard interfaces.
package interfaces

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jvoss/axion/internal/config"
	"github.com/jvoss/axion/internal/netif"
	"github.com/jvoss/axion/internal/schema"
)

// Feature implements engine.Feature.
type Feature struct{ Net netif.Backend }

// Name implements engine.Feature.
func (Feature) Name() string { return "interfaces" }

// NameType accepts the names of configurable interfaces.
var NameType = schema.Match("<ethN|dumN|wgN>", `(eth|dum|wg)(0|[1-9][0-9]{0,3})`)

func kindOf(name string) string {
	switch {
	case strings.HasPrefix(name, "wg"):
		return netif.WireGuard
	case strings.HasPrefix(name, "dum"):
		return netif.Dummy
	}
	return netif.Ethernet
}

// Schema implements engine.Feature.
func (Feature) Schema() []*schema.Node {
	return []*schema.Node{{
		Name: "interfaces", Help: "Network interfaces", Kind: schema.List, Grouped: true, Type: NameType,
		Children: []*schema.Node{
			{Name: "description", Help: "Free text", Kind: schema.Leaf, Type: schema.Text},
			{Name: "disable", Help: "Keep the interface down", Kind: schema.Flag},
			{Name: "mtu", Help: "Maximum packet size in bytes", Kind: schema.Leaf, Type: schema.Uint(576, 9216)},
			{
				Name: "family", Help: "Protocol family", Kind: schema.List, Type: schema.Enum("inet", "inet6"),
				Children: []*schema.Node{
					{Name: "address", Help: "Interface address", Kind: schema.List, Type: schema.InterfaceAddress},
				},
			},
			{Name: "wireguard", Help: "WireGuard tunnel (wgN only)", Children: []*schema.Node{
				{Name: "private-key", Help: "Private key of this router", Kind: schema.Leaf, Type: schema.Key32, Secret: true, Required: true},
				{Name: "listen-port", Help: "UDP port", Kind: schema.Leaf, Type: schema.Uint(1, 65535)},
				{Name: "peer", Help: "Remote end", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
					{Name: "public-key", Help: "Public key of the peer", Kind: schema.Leaf, Type: schema.Key32, Required: true},
					{Name: "preshared-key", Help: "Additional symmetric key", Kind: schema.Leaf, Type: schema.Key32, Secret: true},
					{Name: "endpoint", Help: "Where to reach the peer", Kind: schema.Leaf, Type: schema.Endpoint},
					{Name: "allowed-ips", Help: "Prefixes routed to and accepted from the peer", Kind: schema.LeafList, Type: schema.Prefix},
					{Name: "persistent-keepalive", Help: "Seconds between keepalives", Kind: schema.Leaf, Type: schema.Uint(1, 65535)},
				}},
			}},
		},
	}}
}

// Validate implements engine.Feature.
func (Feature) Validate(c *config.Node) []error {
	var errs []error
	owner := map[netip.Addr]string{}
	for _, i := range c.Entries("interfaces") {
		fail := func(format string, a ...any) {
			errs = append(errs, fmt.Errorf("interfaces "+i.Key+": "+format, a...))
		}
		for _, f := range i.Entries("family") {
			for _, e := range f.Entries("address") {
				p := netip.MustParsePrefix(e.Key)
				a := p.Addr()
				if a.Is4() != (f.Key == "inet") {
					fail("address %s does not belong in family %s", p, f.Key)
				}
				if a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() {
					fail("address %s cannot be assigned to an interface", p)
				}
				if a.IsLinkLocalUnicast() && a.Is6() {
					continue // unique per link only
				}
				if o, used := owner[a]; used {
					fail("address %s is already used on %s", a, o)
				}
				owner[a] = i.Key
			}
			if f.Key == "inet6" && len(f.Children) > 0 && i.Int("mtu", 1500) < 1280 {
				fail("IPv6 needs an mtu of at least 1280")
			}
		}
		wg := i.Get("wireguard")
		if kindOf(i.Key) != netif.WireGuard {
			if wg != nil {
				fail("only wgN interfaces can have a wireguard section")
			}
			continue
		}
		if wg == nil {
			fail("the wireguard section is missing")
			continue
		}
		keys, nets := map[string]string{}, map[string]string{}
		for _, p := range wg.Entries("peer") {
			if k := p.Str("public-key"); k != "" {
				if o := keys[k]; o != "" {
					fail("peers %s and %s have the same public-key", o, p.Key)
				}
				keys[k] = p.Key
			}
			for _, a := range p.Strs("allowed-ips") {
				if o := nets[a]; o != "" {
					fail("allowed-ips %s is claimed by peers %s and %s", a, o, p.Key)
				}
				nets[a] = p.Key
			}
		}
	}
	return errs
}

// Check implements engine.Feature.
func (f Feature) Check(_ context.Context, c *config.Node) error {
	links, err := f.Net.Links()
	if err != nil {
		return err
	}
	var errs []error
	for _, i := range c.Entries("interfaces") {
		if kindOf(i.Key) == netif.Ethernet && find(links, i.Key) == nil {
			errs = append(errs, fmt.Errorf("%s does not exist", i.Key))
		}
	}
	return errors.Join(errs...)
}

func find(links []netif.Link, name string) *netif.Link {
	for i := range links {
		if links[i].Name == name {
			return &links[i]
		}
	}
	return nil
}

// Apply implements engine.Feature. One broken interface does not keep the
// others from being configured.
func (f Feature) Apply(_ context.Context, c *config.Node) error {
	links, err := f.Net.Links()
	if err != nil {
		return err
	}
	var errs []error
	note := func(name string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
		}
	}
	for _, l := range links {
		if c.Entry("interfaces", l.Name) != nil {
			continue
		}
		if l.Kind == netif.Ethernet {
			note(l.Name, f.disable(l))
		} else {
			note(l.Name, f.Net.Delete(l.Name))
		}
	}
	for _, i := range c.Entries("interfaces") {
		note(i.Key, f.configure(i, find(links, i.Key)))
	}
	return errors.Join(errs...)
}

func (f Feature) disable(l netif.Link) error {
	errs := []error{f.syncAddresses(l.Name, l.Addresses, nil)}
	if l.Up {
		errs = append(errs, f.Net.SetUp(l.Name, false))
	}
	return errors.Join(errs...)
}

func (f Feature) configure(i *config.Node, l *netif.Link) error {
	kind := kindOf(i.Key)
	if l == nil {
		if kind == netif.Ethernet {
			return errors.New("does not exist")
		}
		if err := f.Net.Create(i.Key, kind); err != nil {
			return err
		}
		l = &netif.Link{Name: i.Key}
	}
	mtu := 1500
	if kind == netif.WireGuard {
		mtu = 1420
		if err := f.Net.SetTunnel(i.Key, tunnel(i.Get("wireguard"))); err != nil {
			return err
		}
	}
	if mtu = i.Int("mtu", mtu); mtu != l.MTU {
		if err := f.Net.SetMTU(i.Key, mtu); err != nil {
			return fmt.Errorf("mtu %d: %w", mtu, err)
		}
	}
	// Up comes first: the kernel drops IPv6 addresses when a link goes down.
	if up := !i.Has("disable"); up != l.Up {
		if err := f.Net.SetUp(i.Key, up); err != nil {
			return err
		}
	}
	var want []netip.Prefix
	for _, fam := range i.Entries("family") {
		for _, a := range fam.Entries("address") {
			want = append(want, netip.MustParsePrefix(a.Key))
		}
	}
	return f.syncAddresses(i.Key, l.Addresses, want)
}

// syncAddresses adds before it removes, to keep sessions that can survive.
func (f Feature) syncAddresses(name string, have, want []netip.Prefix) error {
	var errs []error
	for _, a := range want {
		if !slices.Contains(have, a) {
			if err := f.Net.AddAddress(name, a); err != nil {
				errs = append(errs, fmt.Errorf("add address %s: %w", a, err))
			}
		}
	}
	for _, a := range have {
		// Link-local IPv6 addresses belong to the kernel.
		if slices.Contains(want, a) || a.Addr().Is6() && a.Addr().IsLinkLocalUnicast() {
			continue
		}
		if err := f.Net.DelAddress(name, a); err != nil {
			errs = append(errs, fmt.Errorf("remove address %s: %w", a, err))
		}
	}
	return errors.Join(errs...)
}

func tunnel(c *config.Node) netif.Tunnel {
	t := netif.Tunnel{PrivateKey: c.Str("private-key"), ListenPort: c.Int("listen-port", 0)}
	for _, p := range c.Entries("peer") {
		peer := netif.Peer{
			PublicKey: p.Str("public-key"), PresharedKey: p.Str("preshared-key"),
			Keepalive: time.Duration(p.Int("persistent-keepalive", 0)) * time.Second,
		}
		if e := p.Str("endpoint"); e != "" {
			peer.Endpoint = netip.MustParseAddrPort(e)
		}
		for _, a := range p.Strs("allowed-ips") {
			peer.AllowedIPs = append(peer.AllowedIPs, netip.MustParsePrefix(a))
		}
		t.Peers = append(t.Peers, peer)
	}
	return t
}
