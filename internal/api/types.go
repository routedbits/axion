// Package api serves the HTTP API. Its types are shared with the client.
package api

import (
	"context"
	"github.com/routedbits/axion/internal/clock"
	"github.com/routedbits/axion/internal/cpu"
	"github.com/routedbits/axion/internal/dyndns"
	"github.com/routedbits/axion/internal/features/nat"
	nat64feature "github.com/routedbits/axion/internal/features/nat64"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/memguard"
	"github.com/routedbits/axion/internal/packages"
	"io"
	"net/netip"
	"time"

	"github.com/routedbits/axion/internal/backup"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/certs"
	"github.com/routedbits/axion/internal/dhcp"
	"github.com/routedbits/axion/internal/dhcprelay"
	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/features/firewall"
	"github.com/routedbits/axion/internal/gateway"
	"github.com/routedbits/axion/internal/guest"
	"github.com/routedbits/axion/internal/hardware"
	"github.com/routedbits/axion/internal/health"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/lldp"
	"github.com/routedbits/axion/internal/nat64"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/relay"
	"github.com/routedbits/axion/internal/sflow"
	"github.com/routedbits/axion/internal/speedtest"
	"github.com/routedbits/axion/internal/vrrp"
)

// Routing gives access to the state of the routing daemon.
type Routing interface {
	Sessions(ctx context.Context) ([]*bird.Session, error)
	Routes(ctx context.Context, q bird.RouteQuery) (bird.Page, error)
	Summary(ctx context.Context) (bird.Summary, error)
	Connections(ctx context.Context) ([]*bird.Connection, error)
	Advertisements(ctx context.Context) ([]bird.Advertisement, error)
	Origins(ctx context.Context, q bird.OriginQuery) ([]*bird.Origin, bool, error)
	Clear(ctx context.Context, instance, neighbor string, soft bool) error
	ClearCache(ctx context.Context, server string) error
}

// Firewall gives access to packet counters.
type Firewall interface {
	Filters(ctx context.Context) ([]firewall.Filter, error)
	// Rules returns what the kernel uses, in the language of nftables.
	Rules(ctx context.Context) (string, error)
}

// Platform is the machine and its installed software.
type Platform interface {
	Info() (Info, error)
	// Hardware describes the machine, with its serial numbers only if serials is set.
	Hardware(serials bool) (hardware.Hardware, error)
	// Packages lists the software of others in the running system.
	Packages() ([]packages.Component, error)
	Reboot() error
	PowerOff() error
	Disks() ([]Disk, error)
	Install(ctx context.Context, disk string) (*image.Manifest, error)
	Slots() ([]image.Slot, error)
	Upgrade(r io.Reader, o UpgradeOptions) (*image.Manifest, error)
	// Fetch downloads an image and installs it like Upgrade.
	Fetch(ctx context.Context, url string, o UpgradeOptions) (*image.Manifest, error)
	// BootSlot selects the slot for the next start.
	BootSlot(slot string) (*image.Manifest, error)
	// SpeedTest measures the throughput to another machine.
	SpeedTest(ctx context.Context, o speedtest.Options, emit func(speedtest.Result) error) error
	// Capture writes packets until ctx ends.
	Capture(ctx context.Context, o CaptureOptions, w io.Writer) error
	RollbackSoftware() (*image.Manifest, error)
}

// Health watches the services of the router.
type Health interface {
	Services() ([]health.Service, error)
	Restart(name string) error
}

// DHCP knows the addresses that servers have assigned.
type DHCP interface{ Leases() []dhcp.Lease }

// Certificates knows the certificates of the router.
type Certificates interface {
	Status() []certs.Status
	Renew(name string) error
}

// Backups copies configurations to git repositories.
type Backups interface {
	Status() []backup.Status
	Push(name string, adopt bool) error
}

// DynamicDNS lets names follow the addresses of the router.
type DynamicDNS interface {
	Status() []dyndns.Status
	Update(name string, adopt bool) error
}

// ClearLockoutRequest lets an address log in again, or all if there is none.
type ClearLockoutRequest struct {
	Source string `json:"source,omitempty"`
}

// ClearCacheRequest restarts the connection to an RPKI server.
type ClearCacheRequest struct {
	Server string `json:"server"`
}

// ClearNeighborsResult has the number of neighbors that were forgotten.
type ClearNeighborsResult struct {
	Cleared int `json:"cleared"`
}

// ClearStationRequest restarts the connection to a BMP station.
type ClearStationRequest struct {
	Station string `json:"station"`
}

// ClearRequest restarts a BGP session.
type ClearRequest struct {
	Instance string `json:"instance,omitempty"`
	Neighbor string `json:"neighbor"`
	// Soft only has the routes sent again and evaluated.
	Soft bool `json:"soft,omitempty"`
}

// MaintenanceRequest says what to take out of service: a BGP neighbor, an interface or, without
// them, the whole router.
type MaintenanceRequest struct {
	maintenance.Target
	// Text is for the log and, when the sessions are closed, the neighbors.
	Text string `json:"text,omitempty"`
	// Minutes until it ends by itself, 0 for never. For a restart, the longest time for each of
	// its waits, 0 for DefaultDrain.
	Minutes int `json:"minutes,omitempty"`
}

// UpgradeOptions say what to do with a system image.
type UpgradeOptions struct {
	// SHA256 is the checksum that the file must have, "" for any.
	SHA256 string `json:"sha256,omitempty"`
	// Stage installs the image without booting it at the next start.
	Stage bool `json:"stage,omitempty"`
}

// FetchRequest names a system image to download. Without a checksum, the URL
// must be https.
type FetchRequest struct {
	URL string `json:"url"`
	UpgradeOptions
}

// ConfigFetchRequest names a configuration to download into the candidate. Without a
// checksum, the URL must be https.
type ConfigFetchRequest struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256,omitempty"`
	Format string `json:"format,omitempty"` // text, set or json
	Mode   string `json:"mode,omitempty"`   // merge or replace
}

// SelectRequest selects a slot, a or b.
type SelectRequest struct {
	Slot string `json:"slot"`
}

// Info describes the system.
type Info struct {
	// Machine is missing in a container, as it is that of the host.
	Machine        hardware.Identity `json:"machine,omitzero"`
	Hostname       string            `json:"hostname"`
	Domain         string            `json:"domain,omitempty"`
	Version        string            `json:"version"`
	Kernel         string            `json:"kernel"`
	Slot           string            `json:"slot"` // "" when running from the ISO
	Container      bool              `json:"container"`
	Uptime         int64             `json:"uptime_seconds"`
	MemoryTotal    int64             `json:"memory_total_bytes"`
	MemoryFree     int64             `json:"memory_available_bytes"`
	SwapTotal      int64             `json:"swap_total_bytes"` // compressed, in memory
	SwapFree       int64             `json:"swap_free_bytes"`
	CPUs           int               `json:"cpus"`
	CPUPercent     float64           `json:"cpu_percent"` // of all CPUs, over the last seconds
	Load           float64           `json:"load"`        // over the last minute
	Connections    int64             `json:"connections"` // tracked for the firewall
	ConnectionsMax int64             `json:"connections_max"`
	TLSFingerprint string            `json:"tls_fingerprint,omitempty"`
	SSHFingerprint string            `json:"ssh_fingerprint,omitempty"`
	CommitDeadline time.Time         `json:"commit_confirm_deadline,omitzero"`
	// Unused is set if a saved configuration is newer than the active one, but cannot be used.
	Unused *engine.Unused `json:"unused_commit,omitempty"`
	Failed *FailedVersion `json:"failed_version,omitempty"`
}

// FailedVersion is new software that was not kept: the router has returned to the previous version.
type FailedVersion struct {
	Slot    string    `json:"slot"`
	Version string    `json:"version"`
	Time    time.Time `json:"time"`
	Reason  string    `json:"reason"`
}

// Disk is a possible installation target.
type Disk struct {
	Name  string `json:"name"`
	Size  int64  `json:"size_bytes"`
	Model string `json:"model,omitempty"`
}

// LogoutRequest ends one login of somebody else, or all of a user.
type LogoutRequest struct {
	ID   uint64 `json:"id,omitempty"`
	User string `json:"user,omitempty"`
}

// LogoutResult has the number of logins that were ended, and of SSH connections
// without a session.
type LogoutResult struct {
	Ended int `json:"ended"`
}

// LoginRequest opens a session.
type LoginRequest struct {
	User     string `json:"user"`
	Password string `json:"password"`
}

// Session describes the caller.
type Session struct {
	Token string `json:"token,omitempty"`
	User  string `json:"user"`
	Class string `json:"class"`
	// For interactive sessions.
	Message    string `json:"message,omitempty"`
	HideStatus bool   `json:"hide_status,omitempty"`
	// IdleMinutes without a key end them; 0 is never.
	IdleMinutes int `json:"idle_minutes,omitempty"`
}

// Banner is what everyone may see before the login.
type Banner struct {
	Text string `json:"text"`
}

// EditRequest changes the candidate. All operations succeed or none.
type EditRequest struct {
	Operations []Operation `json:"operations"`
}

// Operation is one change.
type Operation struct {
	// Op is set, delete, before, after, rename or copy. before and after move a list
	// entry next to the entry named by Ref. rename and copy need To.
	Op   string   `json:"op"`
	Path []string `json:"path"`
	Ref  string   `json:"ref,omitempty"`
	// To is the new path of a list entry, in the same list or in another of its kind.
	To []string `json:"to,omitempty"`
}

// EditResult is the answer to an edit that renamed something.
type EditResult struct {
	// References are the statements that had the old name and now have the new one.
	References []string `json:"references"`
}

// CommitRequest activates the candidate.
type CommitRequest struct {
	Comment string `json:"comment,omitempty"`
	// ConfirmMinutes rolls back automatically unless a second commit follows.
	ConfirmMinutes int `json:"confirm_minutes,omitempty"`
	// Revision guards against changes made by others in the meantime.
	Revision uint64 `json:"revision,omitempty"`
}

// RollbackRequest loads an earlier configuration into the candidate.
type RollbackRequest struct {
	ID int `json:"id"`
}

// Commit is an entry of the commit history.
type Commit struct {
	ID      int       `json:"id"` // argument for rollback
	Time    time.Time `json:"time"`
	User    string    `json:"user"`
	Comment string    `json:"comment,omitempty"`
}

// Routes is the answer to a route query.
type Routes struct {
	// Lookup is set if the routes to a name were asked for.
	Lookup *Lookup `json:"lookup,omitempty"`
	bird.Page
}

// Lookup is what DNS has told this router about a name.
type Lookup struct {
	Name      string       `json:"name"`
	Addresses []netip.Addr `json:"addresses"`
	// More addresses were left out.
	More int `json:"more,omitempty"`
	// Failed are the families for which there was no answer, inet or inet6.
	Failed []string `json:"failed,omitempty"`
	// Without are those of the addresses to which no route was found.
	Without []netip.Addr `json:"without_route,omitempty"`
}

// Origins is a part of the validated origins.
type Origins struct {
	Prefixes []*bird.Origin `json:"prefixes"`
	// Truncated is set if there are more than were asked for.
	Truncated bool `json:"truncated"`
}

// KeyPair is a WireGuard key pair.
type KeyPair struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// APIToken is a new token and the hash to configure for it.
type APIToken struct {
	Token string `json:"token"`
	Hash  string `json:"hash"`
}

// InstallRequest names the disk to erase.
type InstallRequest struct {
	Disk string `json:"disk"`
}

// Error is the body of every failed request.
type Error struct {
	Message string `json:"error"`
}

// Interface is an interface with its description from the configuration.
type Interface struct {
	netif.Link
	Description string `json:"description,omitempty"`
}

// Status bundles read-only access to interfaces.
type Status interface {
	Links() ([]netif.Link, error)
	Tunnels() ([]netif.TunnelStatus, error)
	Neighbors() ([]netif.Neighbor, error)
	ClearNeighbors(q netif.NeighborQuery) (int, error)
	MACs() ([]netif.LearnedMAC, error)
	Offloading(name string) ([]netif.Offloading, error)
	// Pluggables may know of more modules soon after somebody looks.
	Pluggables(name string, looks bool) ([]netif.Pluggable, error)
}

// Memory is the protection against its exhaustion.
type Memory interface {
	Status() memguard.Status
	Resume(ctx context.Context) error
}

// Maintenance takes the router, a neighbor or an interface out of service.
type Maintenance interface {
	Work() []maintenance.Work
	Drained() maintenance.Scope
	Status(ctx context.Context) ([]maintenance.Status, error)
	Start(ctx context.Context, t maintenance.Target, text string, duration time.Duration) error
	CloseSessions(ctx context.Context, t maintenance.Target) error
	Stop(ctx context.Context, t maintenance.Target) error
	Restart(ctx context.Context, text string, longest time.Duration) error
}

// Gateways watches the gateways of static routes.
type Gateways interface{ Status() []gateway.Status }

// DHCPRelay serves hosts that ask for an address.
type DHCPRelay interface{ Status() []dhcprelay.Status }

// LLDP hears the other ends of cables.
type LLDP interface{ Neighbors() []lldp.Neighbor }

// BMP connects to the stations that hear about BGP sessions.
type BMP interface {
	Status() []relay.Status
	Clear(station string) error
}

// VRRP shares addresses with other routers.
type VRRP interface{ Status() []vrrp.Status }

// SpeedServer lets others measure their throughput to this router.
type SpeedServer interface{ Status() speedtest.ServerStatus }

// SFlow samples the traffic.
type SFlow interface{ Status() sflow.Status }

// Clock follows NTP servers.
type Clock interface {
	Status() clock.Status
	Set(t time.Time) error
}

// CPU tells what the processors do.
type CPU interface {
	Usage() cpu.Usage
	Processes(ctx context.Context) ([]cpu.Process, error)
}

// Guest is what the host of a virtual machine talks to.
type Guest interface{ Status() guest.Status }

// ClockRequest sets the clock.
type ClockRequest struct {
	Time string `json:"time"` // see clock.Parse
}

// NAT gives access to the translation of addresses.
type NAT interface {
	Rules(ctx context.Context) ([]nat.Rule, error)
	Translations(within netip.Prefix, limit int) (l []nat.Translation, more bool, err error)
}

// NAT64 lets IPv6 hosts reach IPv4 ones.
type NAT64 interface {
	State(ctx context.Context) (nat64feature.State, error)
	// Recent is a state that may be a minute old.
	Recent(ctx context.Context) (nat64feature.State, error)
	Clients() ([]nat64.Client, error)
}

// Translations is the answer to a query for active translations.
type Translations struct {
	Translations []nat.Translation `json:"translations"`
	// Truncated is set if there are more than were asked for.
	Truncated bool `json:"truncated"`
}

// Lock tells who has the exclusive right to change the configuration.
type Lock struct {
	// ID proves it, in the header Axion-Lock. Only the holder gets it.
	ID    string    `json:"id,omitempty"`
	User  string    `json:"user"`
	From  string    `json:"from"`
	Since time.Time `json:"since"`
}

// LockStatus has the lock, or null.
type LockStatus struct {
	Lock *Lock `json:"lock"`
}
