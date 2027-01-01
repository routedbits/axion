// Package lldp configures who learns from this router what it is, on the cable.
package lldp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/lldp"
	"github.com/routedbits/axion/internal/schema"
)

// Feature implements engine.Feature.
type Feature struct {
	Configure func(lldp.Options)
}

const (
	all      = "all"
	hostName = "host-name"
	version  = "software-version"
	// description is that of the interface, which may be meant for nobody else.
	description = "port-description"
	none        = "none"
	maxAddrs    = 4
)

// card follows when the interface is renamed.
var card = schema.Pointing(schema.Match("<all|ethN>", `all|eth(0|[1-9][0-9]{0,3})`), interfaces.Path,
	func(_ string, path []string) string { return path[len(path)-1] })

// Name implements engine.Feature.
func (Feature) Name() string { return "lldp" }

// Schema implements engine.Feature.
func (Feature) Schema() []*schema.Node {
	return []*schema.Node{schema.NewContainer("protocols", "Routing protocols",
		schema.NewContainer("lldp", "Tell the other ends of cables who this router is, and hear who they are. It belongs to the cable, so it has no addresses, VLANs or routing instances",
			schema.NewList("interface", "Network card, or all of them", card,
				schema.NewFlag("disable", "Neither send nor receive, to except it from all"),
				schema.NewFlag("receive-only", "Hear others, but tell them nothing")),
			schema.NewLeafList("send", "What to tell besides the name of the port and a hardware address. Default: host-name", schema.Enum(hostName, description, version, none)),
			schema.NewLeafList("management-address", "Address of this router to tell, IPv4 or IPv6. Default: none", schema.Address)))}
}

// Validate implements engine.Feature.
func (Feature) Validate(c *config.Node) []error {
	n := c.Get("protocols", "lldp")
	if n == nil {
		return nil
	}
	var errs []error
	if len(n.Entries("interface")) == 0 {
		errs = append(errs, errors.New("protocols lldp: needs at least one interface, or all"))
	}
	for _, i := range n.Entries("interface") {
		if i.Has("disable") && i.Has("receive-only") {
			errs = append(errs, fmt.Errorf("protocols lldp interface %s: disable and receive-only exclude each other", i.Key))
		}
	}
	if send := n.Strs("send"); len(send) > 1 && slices.Contains(send, none) {
		errs = append(errs, errors.New("protocols lldp send: none excludes everything else"))
	}
	l := n.Strs("management-address")
	if len(l) > maxAddrs {
		errs = append(errs, fmt.Errorf("protocols lldp management-address: at most %d", maxAddrs))
	}
	for _, a := range l {
		if ip := netip.MustParseAddr(a); ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
			errs = append(errs, fmt.Errorf("protocols lldp management-address %s: cannot be the address of a router", a))
		}
	}
	return errs
}

// Check implements engine.Feature.
func (Feature) Check(context.Context, *config.Node) error { return nil }

// Apply implements engine.Feature.
func (f Feature) Apply(_ context.Context, c *config.Node) error {
	f.Configure(options(c))
	return nil
}

func options(c *config.Node) lldp.Options {
	n := c.Get("protocols", "lldp")
	o := lldp.Options{}
	if n == nil {
		return o
	}
	describe := func(name string) string {
		if !slices.Contains(n.Strs("send"), description) {
			return ""
		}
		return c.Entry("interfaces", name).Str("description")
	}
	o.Ports, o.Descriptions = map[string]lldp.Port{}, map[string]string{}
	for _, i := range n.Entries("interface") {
		p := lldp.Port{Send: !i.Has("receive-only")}
		switch {
		case i.Key == all && !i.Has("disable"):
			o.Others = &p
		case i.Key == all:
		case i.Has("disable"):
			o.Off = append(o.Off, i.Key)
		default:
			p.Description = describe(i.Key)
			o.Ports[i.Key] = p
		}
	}
	for _, i := range c.Entries("interfaces") {
		o.Descriptions[i.Key] = describe(i.Key)
	}
	send := n.Strs("send")
	o.Hostname, o.Version = len(send) == 0 || slices.Contains(send, hostName), slices.Contains(send, version)
	for _, a := range n.Strs("management-address") {
		o.Addresses = append(o.Addresses, netip.MustParseAddr(a))
	}
	return o
}
