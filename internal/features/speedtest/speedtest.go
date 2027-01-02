// Package speedtest configures the server against which others can measure their
// throughput.
package speedtest

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/features/telemetry"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/speedtest"
	"github.com/routedbits/axion/internal/vrf"
)

// Feature implements engine.Feature.
type Feature struct {
	Configure func(*speedtest.ServerOptions)
	// Hold stops a server with other options.
	Hold func(*speedtest.ServerOptions)
	// Protected tells whether the firewall keeps others away from such a server.
	Protected func(*speedtest.ServerOptions) bool
}

// Name implements engine.Feature.
func (Feature) Name() string { return "speed-test" }

// Schema implements engine.Feature.
func (Feature) Schema() []*schema.Node {
	instance := vrf.Selector()
	instance.Help = "Routing instance in which it is reachable (default: default)"
	return []*schema.Node{schema.NewContainer("system", "Host name, users and management services",
		schema.NewContainer("services", "Management services",
			schema.NewContainer("speed-test", "Server for iperf3, against which others measure their throughput",
				schema.NewLeafList("allow", "Networks that may use it, over IPv4 and IPv6; nobody else can", schema.Prefix),
				schema.NewLeaf("port", fmt.Sprintf("TCP and UDP port (default: %d)", speedtest.DefaultPort), schema.Uint(speedtest.LowestPort, speedtest.HighestPort)),
				schema.NewLeaf("max-duration", fmt.Sprintf("Seconds that a test may take (default: %d)", speedtest.MaxDuration), schema.Uint(1, speedtest.LongestDuration)),
				schema.NewLeaf("bitrate-limit", "Refuse tests that ask for more, and end those that are faster (default: no limit)", schema.Bandwidth),
				instance)))}
}

// Options returns what is configured, or nil.
func Options(c *config.Node) *speedtest.ServerOptions {
	n := c.Get("system", "services", "speed-test")
	if n == nil {
		return nil
	}
	o := &speedtest.ServerOptions{Port: n.Int("port", speedtest.DefaultPort), MaxDuration: n.Int("max-duration", speedtest.MaxDuration), Instance: vrf.Selected(n)}
	if b := n.Str("bitrate-limit"); b != "" {
		o.Bitrate, _ = schema.BitsPerSecond(b) // checked by the schema
	}
	return o
}

// Allowed returns the networks that may use the server.
func Allowed(c *config.Node) (out []netip.Prefix) {
	for _, s := range c.Get("system", "services", "speed-test").Strs("allow") {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// Validate implements engine.Feature.
func (Feature) Validate(c *config.Node) []error {
	o := Options(c)
	if o == nil {
		return nil
	}
	var errs []error
	if len(Allowed(c)) == 0 {
		errs = append(errs, errors.New("system services speed-test: allow is missing, or anybody could fill the line"))
	}
	port := strconv.Itoa(o.Port)
	used := append(system.Ports(c), telemetry.Ports(c)...)
	for _, i := range c.Entries("interfaces") {
		used = append(used, i.Get("wireguard").Str("listen-port"))
	}
	used = append(used, interfaces.SessionPorts(c)...)
	used = append(used, "3784", "3785", "4784") // BFD
	if slices.Contains(used, port) {
		errs = append(errs, fmt.Errorf("system services speed-test: something else uses port %s", port))
	}
	return errs
}

// Check implements engine.Feature.
func (Feature) Check(context.Context, *config.Node) error { return nil }

// Apply implements engine.Feature.
func (f Feature) Apply(_ context.Context, c *config.Node) error {
	o := Options(c)
	if o != nil && !f.Protected(o) {
		f.Configure(nil)
		return errors.New("the server does not run, as its firewall rules are not loaded")
	}
	f.Configure(o)
	return nil
}
