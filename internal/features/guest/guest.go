// Package guest configures what the host of a virtual machine may do.
package guest

import (
	"context"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/guest"
	"github.com/routedbits/axion/internal/schema"
)

// Feature implements engine.Feature.
type Feature struct {
	// Configure sets what is allowed.
	Configure func(guest.Options)
}

// Name implements engine.Feature.
func (Feature) Name() string { return "guest-agent" }

// Schema implements engine.Feature.
func (Feature) Schema() []*schema.Node {
	flag := schema.NewFlag
	return []*schema.Node{{Name: "system", Help: "System settings: host name, users, and management services", Children: []*schema.Node{
		{Name: "guest-agent", Help: "QEMU guest agent, active by default; cannot run commands, read files, or set passwords", Children: []*schema.Node{
			flag("disable", "Disable the guest agent"),
			flag("no-addresses", "Do not report interfaces and addresses"),
			flag("no-shutdown", "Refuse shutdown and restart by the agent; the virtual power button still works"),
			flag("no-freeze", "Refuse to suspend disk writes for backups and snapshots"),
		}},
	}}}
}

// Validate implements engine.Feature.
func (Feature) Validate(*config.Node) []error { return nil }

// Check implements engine.Feature.
func (Feature) Check(context.Context, *config.Node) error { return nil }

// Apply implements engine.Feature.
func (f Feature) Apply(_ context.Context, c *config.Node) error {
	n := c.Get("system", "guest-agent")
	f.Configure(guest.Options{Disabled: n.Has("disable"), NoAddresses: n.Has("no-addresses"), NoShutdown: n.Has("no-shutdown"), NoFreeze: n.Has("no-freeze")})
	return nil
}
