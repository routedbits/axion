// Package dns configures servers that answer for zones of the user.
package dns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/dns"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/vrf"
)

// Feature implements engine.Feature.
type Feature struct {
	Configure func([]dns.Server)
	// Fits tells whether servers have enough memory for what they answer with.
	Fits func([]dns.Server) error
	// Unbound, if set, is why servers cannot be in a routing instance here.
	Unbound error
}

const (
	defaultMemory = 64 // MiB
	defaultRate   = 50
)

// Name implements engine.Feature.
func (Feature) Name() string { return "dns" }

// Schema implements engine.Feature.
func (Feature) Schema() []*schema.Node {
	instance := vrf.Selector()
	instance.Help = "Routing instance that the server belongs to. Others cannot ask it (default: default)"
	algorithms := dns.Algorithms()
	return []*schema.Node{schema.NewContainer("dns", "Answer questions about your own zones. This is not a resolver",
		schema.NewList("server", "DNS server with its own zones and addresses, on port 53", schema.Func("<name>", dns.ServerName),
			instance,
			schema.NewLeafList("address", "Address of an interface to answer on, IPv4 or IPv6", schema.Address),
			schema.NewLeafList("service-address", "Address that exists only while the server answers, IPv4 or IPv6. Routing protocols see it as a connected network, so that it can be announced", schema.Address),
			schema.NewLeaf("memory-limit", fmt.Sprintf("Memory that the server may use, in MB. It is restarted if it needs more (default: %d)", defaultMemory), schema.Uint(32, 4096)),
			schema.NewLeaf("response-rate", fmt.Sprintf("Answers per second to one address over UDP, to be of no use for attacks on others. Beyond that, it is told to use TCP (default: %d)", defaultRate), schema.Uint(1, 1000000)),
			schema.NewList("zone", "Zone to answer for. Its contents are not part of the configuration", schema.Func("<zone>", dns.ZoneName),
				schema.NewContainer("dnssec", "Sign the zone, with the same keys on all routers that have it",
					schema.NewList("key", "Signing key. The router never makes or replaces keys", schema.Name,
						schema.NewLeaf("algorithm", "Algorithm of the key (default: "+algorithms[0]+")", schema.Enum(algorithms...)),
						schema.NewLeaf("role", "What it signs: everything, only the keys, or everything else (default: csk)", schema.Enum(dns.CSK, dns.KSK, dns.ZSK)),
						&schema.Node{Name: "private-key", Help: "Private key, PKCS #8 or the number behind PrivateKey: in files of other servers, in base64", Kind: schema.Leaf, Type: schema.Func("<key>", dns.ParsePrivate), Secret: true, Required: true},
						schema.NewFlag("publish-only", "Show the key to resolvers, but do not sign with it yet, or any more")),
					schema.NewFlag("nsec3", "Hide the names of the zone from those who would list them (NSEC3)"))))),
	}
}

// Servers reads them from a configuration.
func Servers(c *config.Node) (out []dns.Server) {
	for _, n := range c.Get("dns").Entries("server") {
		s := dns.Server{
			Name: n.Key, Instance: vrf.Selected(n),
			Addresses: addresses(n, "address"), Service: addresses(n, "service-address"),
			Memory: n.Int("memory-limit", defaultMemory), ResponseRate: n.Int("response-rate", defaultRate),
		}
		for _, z := range n.Entries("zone") {
			zone := dns.Zone{Name: z.Key, NSEC3: z.Get("dnssec").Has("nsec3")}
			for _, k := range z.Get("dnssec").Entries("key") {
				key := dns.Key{Name: k.Key, Algorithm: k.Str("algorithm"), Role: k.Str("role"), Private: k.Str("private-key"), PublishOnly: k.Has("publish-only")}
				if key.Algorithm == "" {
					key.Algorithm = dns.Algorithms()[0]
				}
				if key.Role == "" {
					key.Role = dns.CSK
				}
				zone.Keys = append(zone.Keys, key)
			}
			s.Zones = append(s.Zones, zone)
		}
		out = append(out, s)
	}
	return out
}

func addresses(n *config.Node, name string) (out []netip.Addr) {
	for _, a := range n.Strs(name) {
		out = append(out, netip.MustParseAddr(a)) // valid by its type
	}
	return out
}

// Validate implements engine.Feature.
func (Feature) Validate(c *config.Node) []error {
	var errs []error
	type place struct {
		instance string
		address  netip.Addr
	}
	used := map[place]string{}
	for _, i := range interfaces.List(c) {
		for _, f := range i.Entries("family") {
			for _, a := range f.Entries("address") {
				used[place{vrf.Of(c, i.Name), netip.MustParsePrefix(a.Key).Addr()}] = "interfaces " + i.Name
			}
		}
	}
	taken := map[place]string{}
	servers := Servers(c)
	if len(servers) > dns.MaxServers {
		errs = append(errs, fmt.Errorf("dns: at most %d servers", dns.MaxServers))
	}
	for _, s := range servers {
		wrong := func(format string, a ...any) {
			errs = append(errs, fmt.Errorf("dns server "+s.Name+": "+format, a...))
		}
		if len(s.Addresses)+len(s.Service) == 0 {
			wrong("needs an address or a service-address")
		}
		if len(s.Zones) == 0 {
			wrong("needs at least one zone")
		}
		for _, a := range slices.Concat(s.Addresses, s.Service) {
			if a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a.IsLinkLocalUnicast() {
				wrong("%s cannot be the address of a server", a)
			}
			p := place{s.Instance, a}
			if other, ok := taken[p]; ok {
				wrong("%s is also an address of %s", a, other)
			}
			taken[p] = "dns server " + s.Name
		}
		for _, a := range s.Service {
			if other, ok := used[place{s.Instance, a}]; ok {
				wrong("service-address %s is also an address of %s", a, other)
			}
		}
		for _, z := range s.Zones {
			if n := c.Get("dns").Entry("server", s.Name).Entry("zone", z.Name); n.Has("dnssec") && len(z.Keys) == 0 {
				wrong("zone %s: dnssec needs a key", z.Name)
			} else if err := dns.CheckKeys(z.Keys); err != nil {
				wrong("zone %s dnssec: %w", z.Name, err)
			}
		}
	}
	return errs
}

// Check implements engine.Feature.
func (f Feature) Check(_ context.Context, c *config.Node) error {
	var errs []error
	for _, s := range Servers(c) {
		if s.Instance != "" && f.Unbound != nil {
			errs = append(errs, fmt.Errorf("dns server %s: %w", s.Name, f.Unbound))
		}
	}
	if f.Fits != nil {
		errs = append(errs, f.Fits(Servers(c)))
	}
	return errors.Join(errs...)
}

// Apply implements engine.Feature.
func (f Feature) Apply(_ context.Context, c *config.Node) error {
	f.Configure(Servers(c))
	return nil
}
