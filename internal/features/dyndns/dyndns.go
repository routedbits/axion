// Package dyndns configures names in DNS that point to addresses of this router.
package dyndns

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/dyndns"
	"github.com/routedbits/axion/internal/features/interfaces"
	systemfeature "github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/schema"
)

const (
	defaultTTL  = 60
	longest     = 253 // characters in a name
	inet, inet6 = "inet", "inet6"
)

// Feature implements engine.Feature.
type Feature struct {
	Configure func([]dyndns.Name)
}

var domain = schema.Match("<name>", `([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]`)

func checkName(s string) (string, error) {
	if len(s) > longest {
		return "", fmt.Errorf("longer than %d characters", longest)
	}
	return domain.Parse(s)
}

// Name implements engine.Feature.
func (Feature) Name() string { return "dynamic-dns" }

// Schema implements engine.Feature.
func (Feature) Schema() []*schema.Node {
	provider := schema.NewLeaf("provider", "DNS provider of the domain (see: system dns-provider)", schema.Name)
	provider.Ref, provider.Required = []string{"system", "dns-provider"}, true
	from := schema.NewLeaf("interface", "Interface whose addresses are published, in any routing instance", interfaces.NameType)
	from.Required = true
	return []*schema.Node{schema.NewContainer("system", "System settings: host name, users, and management services",
		schema.NewList("dynamic-dns", "DNS name that is updated with the addresses of an interface", schema.Func("<name>", checkName),
			provider, from,
			schema.NewLeafList("family", "Address families to publish (default: both)", schema.Enum(inet, inet6)),
			schema.NewFlag("allow-private", "Publish private addresses as well, such as 10.0.0.0/8 and fd00::/8"),
			schema.NewLeaf("ttl", fmt.Sprintf("TTL of the DNS records in seconds (default: %d)", defaultTTL), schema.Uint(60, 86400))))}
}

// Validate implements engine.Feature.
func (Feature) Validate(c *config.Node) (errs []error) {
	for _, n := range c.Get("system").Entries("dynamic-dns") {
		if i := n.Str("interface"); i != "" && interfaces.Find(c, i) == nil {
			errs = append(errs, fmt.Errorf("system dynamic-dns %s: there is no interface %s", n.Key, i))
		}
	}
	// All routers without a name would take the records of each other for their own.
	if s := c.Get("system"); len(s.Entries("dynamic-dns")) > 0 && !s.Has("host-name") {
		errs = append(errs, errors.New("system dynamic-dns: needs a host-name, by which the router finds its records again"))
	}
	return errs
}

// Check implements engine.Feature.
func (Feature) Check(context.Context, *config.Node) error { return nil }

// Apply implements engine.Feature.
func (f Feature) Apply(_ context.Context, c *config.Node) error {
	f.Configure(names(c))
	return nil
}

func names(c *config.Node) (out []dyndns.Name) {
	system := c.Get("system")
	for _, n := range system.Entries("dynamic-dns") {
		families := n.Strs("family")
		has := func(f string) bool { return len(families) == 0 || slices.Contains(families, f) }
		out = append(out, dyndns.Name{
			Name: n.Key, Provider: n.Str("provider"), Access: systemfeature.DNSProvider(c, n.Str("provider")),
			Interface: n.Str("interface"), IPv4: has(inet), IPv6: has(inet6), Private: n.Has("allow-private"), TTL: n.Int("ttl", defaultTTL),
			Owner: system.Str("host-name"),
		})
	}
	return out
}
