// Package features lists the features that make up the system.
package features

import (
	"github.com/routedbits/axion/internal/backup"
	"github.com/routedbits/axion/internal/dhcp"
	"github.com/routedbits/axion/internal/dhcprelay"
	"github.com/routedbits/axion/internal/engine"
	backupfeature "github.com/routedbits/axion/internal/features/backup"
	relayfeature "github.com/routedbits/axion/internal/features/dhcprelay"
	"github.com/routedbits/axion/internal/features/firewall"
	guestfeature "github.com/routedbits/axion/internal/features/guest"
	"github.com/routedbits/axion/internal/features/interfaces"
	lldpfeature "github.com/routedbits/axion/internal/features/lldp"
	"github.com/routedbits/axion/internal/features/nat"
	"github.com/routedbits/axion/internal/features/routing"
	sflowfeature "github.com/routedbits/axion/internal/features/sflow"
	"github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/features/telemetry"
	"github.com/routedbits/axion/internal/guest"
	"github.com/routedbits/axion/internal/lldp"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/relay"
)

// Backends connect the features to the machine.
type Backends struct {
	Net    netif.Backend
	Shared bool // the network cards, see interfaces.Feature
	Router routing.Daemon
	// Held tells whether BGP and RPKI must stay down, see routing.Feature.
	Held func() bool
	// Names looks up servers for BIRD.
	Names routing.Names
	// Gateways watches those of static routes.
	Gateways routing.Gateways
	// BMP reaches stations in routing instances.
	BMP *relay.Relay
	// DHCP runs the clients of the interfaces.
	DHCP   *dhcp.Manager
	System system.Feature
	// Backup pushes configurations to git repositories.
	Backup    *backup.Manager
	Telemetry telemetry.Feature
	// Guest sets what the host of a virtual machine may do.
	Guest func(guest.Options)
	// DHCPRelay serves hosts that ask for an address.
	DHCPRelay func([]dhcprelay.Relay)
	// LLDP talks to the other ends of cables.
	LLDP func(lldp.Options)
	// SFlow samples the traffic.
	SFlow *sflowfeature.Feature
}

// All returns the features in the order in which they are applied. The
// firewall comes first, so that no address is ever reachable without it.
func All(b Backends, fw *firewall.Feature, translation *nat.Feature) []engine.Feature {
	ifs := interfaces.Feature{Net: b.Net}
	if b.Shared {
		ifs.Shared = map[string]bool{}
	}
	ifs.SetDHCP = b.DHCP.Set
	b.System.LearnedDNS = b.DHCP.DNS
	return []engine.Feature{
		fw,
		translation,
		ifs,
		routing.Feature{Daemon: b.Router, SetStations: b.BMP.Configure, Held: b.Held, Names: b.Names, Gateways: b.Gateways},
		b.System,
		b.Telemetry,
		backupfeature.Feature{Configure: b.Backup.Configure},
		guestfeature.Feature{Configure: b.Guest},
		relayfeature.Feature{Configure: b.DHCPRelay},
		lldpfeature.Feature{Configure: b.LLDP},
		b.SFlow,
	}
}
