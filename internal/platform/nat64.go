package platform

import (
	"time"

	"github.com/routedbits/axion/internal/nat64"
)

// StartNAT64 implements System.
func (m *Root) StartNAT64(o nat64.Options) error { return m.programs.Start(o) }

// StopNAT64 implements System.
func (m *Root) StopNAT64() error { return m.programs.Stop() }

// ForgetNAT64 implements System.
func (m *Root) ForgetNAT64(idle time.Duration) (nat64.Status, error) { return m.programs.Forget(idle) }

// NAT64Clients implements System.
func (m *Root) NAT64Clients() ([]nat64.Client, error) { return m.programs.Clients() }
