// Package features lists the features that make up the system.
package features

import (
	"net/netip"

	"github.com/routedbits/axion/internal/backup"
	"github.com/routedbits/axion/internal/dhcp"
	"github.com/routedbits/axion/internal/dhcprelay"
	"github.com/routedbits/axion/internal/dyndns"
	"github.com/routedbits/axion/internal/engine"
	backupfeature "github.com/routedbits/axion/internal/features/backup"
	relayfeature "github.com/routedbits/axion/internal/features/dhcprelay"
	dnsfeature "github.com/routedbits/axion/internal/features/dns"
	dyndnsfeature "github.com/routedbits/axion/internal/features/dyndns"
	"github.com/routedbits/axion/internal/features/firewall"
	guestfeature "github.com/routedbits/axion/internal/features/guest"
	"github.com/routedbits/axion/internal/features/interfaces"
	lldpfeature "github.com/routedbits/axion/internal/features/lldp"
	"github.com/routedbits/axion/internal/features/nat"
	nat64feature "github.com/routedbits/axion/internal/features/nat64"
	"github.com/routedbits/axion/internal/features/qos"
	"github.com/routedbits/axion/internal/features/routing"
	sflowfeature "github.com/routedbits/axion/internal/features/sflow"
	speedfeature "github.com/routedbits/axion/internal/features/speedtest"
	"github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/features/telemetry"
	vrrpfeature "github.com/routedbits/axion/internal/features/vrrp"
	"github.com/routedbits/axion/internal/guest"
	"github.com/routedbits/axion/internal/lldp"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/relay"
	"github.com/routedbits/axion/internal/vrrp"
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
	// Maintenance tells what is being taken out of service.
	Maintenance func() []maintenance.Work
	// Drained is told what runs over the interfaces among it.
	Drained func(maintenance.Scope)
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
	// NAT64 lets IPv6 hosts reach IPv4 ones.
	NAT64 *nat64feature.Feature
	// Classes share what interfaces may send.
	Classes *qos.Feature
	// DNS runs servers for zones.
	DNS dnsfeature.Feature
	// DynamicDNS lets names follow the addresses of interfaces.
	DynamicDNS func([]dyndns.Name)
	// VRRP shares addresses with other routers.
	VRRP func([]vrrp.Group)
	// SpeedTest runs the server against which others measure.
	SpeedTest speedfeature.Feature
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
	ifs.SetDHCP, ifs.StopDHCP = b.DHCP.Set, b.DHCP.Stop
	b.System.LearnedDNS = b.DHCP.DNS
	fw.HoldSpeedTest, b.SpeedTest.Protected = b.SpeedTest.Hold, fw.Protects
	return []engine.Feature{
		fw,
		translation,
		ifs,
		b.NAT64, // between routing instances
		b.Classes,
		routing.Feature{Daemon: b.Router, SetStations: b.BMP.Configure, Held: b.Held, Names: b.Names, Gateways: b.Gateways, Maintenance: b.Maintenance, Drained: b.Drained, LinkLocals: func() map[string]netip.Addr { return linkLocals(b.Net) }},
		b.System,
		b.Telemetry,
		backupfeature.Feature{Configure: b.Backup.Configure},
		guestfeature.Feature{Configure: b.Guest},
		relayfeature.Feature{Configure: b.DHCPRelay},
		lldpfeature.Feature{Configure: b.LLDP},
		b.DNS,
		dyndnsfeature.Feature{Configure: b.DynamicDNS},
		vrrpfeature.Feature{Configure: b.VRRP, Maintenance: b.Maintenance},
		b.SpeedTest,
		b.SFlow,
	}
}

// linkLocals are the addresses that the kernel makes from the MAC addresses of interfaces.
func linkLocals(n netif.Backend) map[string]netip.Addr {
	links, _ := n.Links() // without them, BIRD chooses
	out := make(map[string]netip.Addr, len(links))
	for _, l := range links {
		out[l.Name] = netif.LinkLocal(l.MAC).Addr()
	}
	return out
}
