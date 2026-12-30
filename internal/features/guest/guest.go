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
	flag := func(name, help string) *schema.Node {
		return &schema.Node{Name: name, Help: help, Kind: schema.Flag}
	}
	return []*schema.Node{{Name: "system", Help: "Host settings", Children: []*schema.Node{
		{Name: "guest-agent", Help: "Answer the host of this virtual machine, if it offers the channel of the QEMU guest agent. It can never run commands, read files or set passwords", Children: []*schema.Node{
			flag("disable", "Do not answer at all"),
			flag("no-addresses", "Do not tell interfaces and addresses"),
			flag("no-shutdown", "Do not turn off or restart for the agent; the virtual power button still works"),
			flag("no-freeze", "Do not stop writing to the disk for backups and snapshots"),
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
