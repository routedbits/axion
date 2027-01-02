package daemon

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/backup"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/certs"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/clock"
	"github.com/routedbits/axion/internal/collector"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/cpu"
	"github.com/routedbits/axion/internal/dhcp"
	"github.com/routedbits/axion/internal/dhcprelay"
	"github.com/routedbits/axion/internal/dns"
	"github.com/routedbits/axion/internal/dnsprovider"
	"github.com/routedbits/axion/internal/dyndns"
	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/features"
	dnsfeature "github.com/routedbits/axion/internal/features/dns"
	"github.com/routedbits/axion/internal/features/firewall"
	"github.com/routedbits/axion/internal/features/nat"
	nat64feature "github.com/routedbits/axion/internal/features/nat64"
	"github.com/routedbits/axion/internal/features/qos"
	"github.com/routedbits/axion/internal/features/routing"
	sflowfeature "github.com/routedbits/axion/internal/features/sflow"
	speedfeature "github.com/routedbits/axion/internal/features/speedtest"
	"github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/features/telemetry"
	vrrpfeature "github.com/routedbits/axion/internal/features/vrrp"
	"github.com/routedbits/axion/internal/gateway"
	"github.com/routedbits/axion/internal/guest"
	"github.com/routedbits/axion/internal/health"
	"github.com/routedbits/axion/internal/lldp"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/maintenance"
	"github.com/routedbits/axion/internal/memguard"
	"github.com/routedbits/axion/internal/names"
	"github.com/routedbits/axion/internal/nat64"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/platform"
	"github.com/routedbits/axion/internal/privileged"
	"github.com/routedbits/axion/internal/probe"
	"github.com/routedbits/axion/internal/relay"
	"github.com/routedbits/axion/internal/sflow"
	"github.com/routedbits/axion/internal/speedtest"
	"github.com/routedbits/axion/internal/sshd"
	"github.com/routedbits/axion/internal/supervise"
	export "github.com/routedbits/axion/internal/telemetry"
	"github.com/routedbits/axion/internal/vrf"
	"github.com/routedbits/axion/internal/vrrp"
)

// parts are the parts of the daemon. To add one: create it in build, tell the
// others about it in the same place, and run it in start.
type parts struct {
	version   string
	container bool
	log       *slog.Logger
	logs      *logs.Buffer
	tasks     *supervise.Supervisor
	again     chan struct{} // asks to apply the configuration again
	trial     atomic.Bool   // the system image is new, and nobody knows whether it works

	// The machine and what runs on it.
	machine     *platform.Machine
	watch       *health.Monitor
	guard       *memguard.Guard
	maintenance *maintenance.Manager
	clock       *clock.Client
	guest       *guest.Agent
	links       *netif.Monitor
	leases      *dhcp.Manager
	router      bird.Daemon
	firewall    *firewall.Feature
	nat         *nat.Feature
	nat64       *nat64feature.Feature
	nat64s      *nat64.Manager
	cpu         *cpu.Meter
	gateways    *gateway.Tracker
	dhcp        *dhcprelay.Agent
	bmp         *relay.Relay
	lldp        *lldp.Agent
	dns         *dns.Manager
	vrrp        *vrrp.Agent
	sflow       *sflow.Agent
	speed       *speedtest.Server
	names       *names.Cache

	// Management.
	engine       *engine.Engine
	logins       *auth.Authenticator
	server       *api.Server
	handler      http.Handler   // of the server
	remote       *api.Listeners // the API
	scrape       *api.Listeners // metrics
	shell        *sshd.Server
	certificates *certs.Manager
	backups      *backup.Manager
	dynamicDNS   *dyndns.Manager
}

// build creates all parts, but runs none of them. Some use p.engine and p.logins,
// which come last: such functions must not be called before build returns.
func build(version string, buffer *logs.Buffer, log *slog.Logger, tasks *supervise.Supervisor, container bool, exit func()) (*parts, error) {
	p := &parts{version: version, container: container, log: log, logs: buffer, tasks: tasks, again: make(chan struct{}, 1)}
	cert, fingerprint, err := api.Certificate(filepath.Join(configDir, "tls.pem"))
	if err != nil {
		return nil, err
	}
	hostKey, err := sshd.HostKey(filepath.Join(configDir, "ssh_host_key"))
	if err != nil {
		return nil, err
	}

	p.links = netif.NewMonitor(netif.Kernel{})
	p.router = bird.Daemon{
		Socket:       filepath.Join(birdDir, "bird.ctl"),
		Config:       filepath.Join(birdDir, "bird.conf"),
		StartTimeout: 20 * time.Second,
	}
	p.firewall, p.nat = firewall.New(nft.Exec), nat.New(nft.Exec)
	p.firewall.Container = container
	p.gateways = gateway.New(p.logOf("gateway-checks"))
	p.bmp = &relay.Relay{Log: p.log, Sessions: peers(p.router), Parts: p.tasks}
	p.dhcp = &dhcprelay.Agent{Log: p.logOf("dhcp-relay"), Parts: p.tasks}
	p.lldp = lldp.New(p.logOf("lldp"), "axion "+p.version, p.tasks)
	p.vrrp = vrrp.New(p.logOf("vrrp"), p.tasks, vrrp.Kernel{})
	p.vrrp.HasRoute = p.hasRoute
	p.sflow = sflow.New(p.logOf("sflow"), func() ([]sflow.Counters, error) { return sflowfeature.Counters(netif.Kernel{}.Links) })
	p.cpu = &cpu.Meter{Proc: "/proc", Container: container}
	p.names = names.New(p.logOf("server-names"), outbound.Resolver.LookupNetIP)
	p.leases = &dhcp.Manager{
		Net:    netif.Kernel{},
		Socket: filepath.Join(runDir, "dhcp.sock"),
		Log:    p.logOf("dhcp"),
		Parts:  tasks,
	}
	p.buildMachine(exit)
	p.machine.Leaving = p.vrrp.GiveUp

	store := engine.DirStore{Dir: filepath.Join(configDir, "commits"), Keep: keepCommits}
	p.backups = &backup.Manager{
		Dir:     configDir,
		Log:     p.logOf("backup"),
		History: store.List,
		Read:    store.Read,
		Key:     func() (ssh.Signer, error) { return sshd.HostKey(filepath.Join(configDir, "backup.key")) },
		Hide:    p.hideSecrets,
		Files:   p.zoneFiles,
	}
	p.dns.Saved = p.backups.Saved
	providers := dnsprovider.Net{HTTP: http.DefaultClient, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return outbound.Dialer().DialContext(ctx, network, address)
	}}
	p.dynamicDNS = &dyndns.Manager{
		Log:       p.logOf("dynamic-dns"),
		Addresses: netif.LastingAddresses,
		Watch:     netif.WatchAddresses,
		Records:   providers.Open,
	}
	p.certificates = &certs.Manager{
		Dir:     filepath.Join(configDir, "acme"),
		Log:     p.logOf("certificates"),
		HTTP:    http.DefaultClient,
		Records: providers.Open,
		DialDNS: func(ctx context.Context, network, server string) (net.Conn, error) {
			return outbound.Dialer().DialContext(ctx, network, net.JoinHostPort(server, "53"))
		},
		Listen: func(ctx context.Context) (net.Listener, error) {
			return api.ListenOn(ctx, strconv.Itoa(system.ChallengePort))
		},
	}
	outbound.SetCertificates(p.certificates.ForClient)

	sources := p.sources()
	p.buildServer(sources, fingerprint, ssh.FingerprintSHA256(hostKey.PublicKey()))
	p.shell = &sshd.Server{Key: hostKey, Log: log}
	p.remote = &api.Listeners{
		Log:          log,
		TLS:          &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13},
		Certificates: p.certificates.Get,
	}
	p.scrape = &api.Listeners{
		Log:          log,
		Server:       api.HTTPServer(p.server.MetricsHandler(), log),
		Certificates: p.certificates.Get,
	}
	exporter := &export.Exporter{Buffer: buffer, Collect: sources.Collect, Log: log, Parts: tasks}

	p.engine, err = engine.New(backup.Store{Store: store, Saved: p.backups.Saved}, log, p.features(exporter)...)
	if err != nil {
		return nil, err
	}
	p.logins = auth.New(p.engine.Running)
	p.server.Engine, p.server.Auth = p.engine, p.logins
	p.shell.Auth, p.shell.Serve = p.logins, commandLine(p.logins)
	p.handler = p.server.Handler()
	p.remote.Server = api.HTTPServer(p.handler, log)
	return p, nil
}

// logOf returns the log of a part, whose messages users can find by its name.
func (p *parts) logOf(part string) *slog.Logger { return p.log.With("part", part) }

// buildMachine creates what looks after the machine.
func (p *parts) buildMachine(exit func()) {
	p.machine = &platform.Machine{
		System:    privileged.Dial(rootSocket),
		Log:       p.log,
		Version:   p.version,
		Slot:      slot(p.container),
		Container: p.container,
		Proc:      "/proc",
		Sys:       "/sys",
		Assets:    filepath.Join(assetsDir, "boot"),
		Trial:     filepath.Join(configDir, "failed-version.json"),
	}
	p.nat64s = &nat64.Manager{System: p.machine, Log: p.logOf("nat64"), Proc: "/proc"}
	p.nat64 = nat64feature.New(nft.Exec, netif.Kernel{}.SetTranslation, p.nat64s)
	p.nat.Clients = p.nat64s.Clients
	p.watch = &health.Monitor{
		Proc:     "/proc",
		PIDFile:  filepath.Join(birdDir, "bird.pid"),
		Log:      p.log,
		Exit:     exit,
		Watchdog: "/dev/watchdog",
		Parts:    p.tasks,
		Groups:   groupsDir,
		File:     filepath.Join(runDir, "ended"),
		Busy:     func() bool { return p.engine.Busy() },
		Wanted:   p.logs.Used,
		Checks: map[string]func(context.Context) error{
			health.Bird:  p.router.Ping,
			health.Axion: answers(client.Unix(Socket)),
		},
	}
	p.guard = &memguard.Guard{
		Proc:   "/proc",
		File:   filepath.Join(runDir, "memory.json"),
		Log:    p.logOf("memory-protection"),
		Reboot: p.machine.Reboot,
		Events: "/sys/fs/cgroup/bird/memory.events",
		PID:    func() int { return p.watch.PID(health.Bird) },
		Apply:  func(ctx context.Context) error { return p.engine.Reapply(ctx) },
	}
	p.maintenance = &maintenance.Manager{
		File:    filepath.Join(configDir, "maintenance.json"),
		Proc:    "/proc",
		OnTrial: p.trial.Load,
		Reboot:  p.machine.Reboot,
		Log:     p.logOf("maintenance"),
		Routing: p.router,
		Links:   p.links.Links,
		Groups:  p.vrrp.Status,
		Find: func(t maintenance.Target) (maintenance.Target, error) {
			return routing.MaintenanceTarget(p.engine.Running(), t)
		},
		Scope: func(w maintenance.Work) maintenance.Scope {
			return routing.MaintenanceScope(p.engine.Running(), w)
		},
		Own: func() []maintenance.Target { return routing.MaintenanceImports(p.engine.Running()) },
		Apply: func(ctx context.Context) error {
			// In this order, the routes are there before the hosts return.
			for _, f := range []engine.Feature{routing.Feature{}, vrrpfeature.Feature{}} {
				if err := p.engine.ReapplyFeature(ctx, f.Name()); err != nil {
					return err
				}
			}
			return nil
		},
	}
	p.clock = &clock.Client{
		Log:    p.logOf("ntp"),
		Kernel: clock.System{},
		Lookup: outbound.Resolver.LookupHost,
		Dial: func(ctx context.Context, instance, network, address string) (net.Conn, error) {
			return outbound.DialerIn(vrf.Device(instance)).DialContext(ctx, network, address)
		},
	}
	p.guest = &guest.Agent{
		Sys:  "/sys",
		Dev:  "/dev",
		Proc: "/proc",
		Log:  p.logOf("guest-agent"),
		Machine: guest.Machine{
			Identity: func() (guest.Identity, error) {
				i, err := p.machine.Info()
				return guest.Identity{Hostname: i.Hostname, Version: i.Version, Kernel: i.Kernel}, err
			},
			Links:    p.links.Links,
			Reboot:   p.machine.Reboot,
			PowerOff: p.machine.PowerOff,
			Freeze:   p.machine.Freeze,
			Thaw:     p.machine.Thaw,
		},
	}
	p.speed = &speedtest.Server{Start: p.machine.ServeSpeedTests, Log: p.logOf("speed-test")}
	p.dns = &dns.Manager{
		Dir:          dnsDir,
		Contents:     filepath.Join(configDir, "dns"),
		Temp:         runDir,
		Groups:       groupsDir,
		Log:          p.logOf("dns"),
		Parts:        p.tasks,
		Processes:    p.machine,
		Net:          netif.Kernel{},
		ClockProblem: p.clock.Doubt,
	}
	if p.container {
		p.dns.Groups = ""
		p.watch.Watchdog, p.watch.NoRestart = "", platform.ErrContainer
		p.watch.Groups = "" // whoever runs the container limits its memory
		p.clock.Unavailable = "a container has the clock of its host"
		p.guest.Unavailable = "a container is not a virtual machine"
	}
}

// hasRoute tells whether a route to exactly this prefix is in use.
func (p *parts) hasRoute(ctx context.Context, instance string, prefix netip.Prefix) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	l, err := p.router.Routes(ctx, bird.RouteQuery{For: prefix.String(), Instance: instance, Active: true, Limit: 1, Brief: true})
	return len(l.Routes) > 0, err
}

// sources are what metrics are made of.
func (p *parts) sources() collector.Sources {
	return collector.Sources{
		Status:       p.links,
		Routing:      p.router,
		Firewall:     p.firewall,
		NAT:          p.nat,
		NAT64:        p.nat64,
		Platform:     p.machine,
		Health:       p.watch,
		Memory:       p.guard,
		Clock:        p.clock,
		CPU:          p.cpu,
		Gateways:     p.gateways,
		Maintenance:  p.maintenance,
		Places:       func() func(*bird.Session) routing.Place { return routing.Places(p.engine.Running()) },
		DHCPRelay:    p.dhcp,
		LLDP:         p.lldp,
		DNS:          p.dns,
		VRRP:         p.vrrp,
		SFlow:        p.sflow,
		Logs:         p.logs,
		Certificates: p.certificates,
		Authorities:  outbound.Authorities,
		Backups:      p.backups,
		DynamicDNS:   p.dynamicDNS,
		Sources:      func() ([]auth.Source, uint64) { return p.logins.Sources() },
		Log:          p.log,
	}
}

// buildServer creates the API. Its engine and logins follow.
func (p *parts) buildServer(sources collector.Sources, fingerprint, sshFingerprint string) {
	p.server = &api.Server{
		Status:         p.links,
		Routing:        p.router,
		Firewall:       p.firewall,
		NAT:            p.nat,
		NAT64:          p.nat64,
		Platform:       p.machine,
		Health:         p.watch,
		Memory:         p.guard,
		Clock:          p.clock,
		CPU:            p.cpu,
		Gateways:       p.gateways,
		Maintenance:    p.maintenance,
		DHCPRelay:      p.dhcp,
		LLDP:           p.lldp,
		DNS:            p.dns,
		VRRP:           p.vrrp,
		BMP:            p.bmp,
		SpeedServer:    p.speed,
		SFlow:          p.sflow,
		Guest:          p.guest,
		DHCP:           p.leases,
		Log:            p.log,
		Logs:           p.logs,
		Probe:          probe.Run,
		SearchMTU:      probe.SearchMTU,
		Resolver:       outbound.Resolver,
		Download:       outbound.ReadFile,
		Collect:        sources.Collect,
		Certificates:   p.certificates,
		Authorities:    outbound.Authorities,
		Backups:        p.backups,
		DynamicDNS:     p.dynamicDNS,
		Fingerprint:    fingerprint,
		SSHFingerprint: sshFingerprint,
	}
	if p.container {
		p.server.LastResorts = netif.LastResorts
	}
}

// features gives each feature the parts that it configures.
func (p *parts) features(exporter *export.Exporter) []engine.Feature {
	sys := system.Feature{
		ResolvConf:          resolvConf,
		API:                 p.remote,
		SSH:                 p.shell,
		SetHostname:         p.machine.SetHostname,
		SetSerialSpeed:      p.machine.SetSerialSpeed,
		SetDomain:           p.machine.SetDomain,
		SetDevice:           outbound.SetDevice,
		SetCertificates:     p.certificates.Configure,
		SetAuthorities:      outbound.SetAuthorities,
		SetMemoryProtection: p.guard.Configure,
		SetNTP:              p.clock.Configure,
	}
	if p.container {
		sys.SetNameServers = outbound.SetServers // its /etc/resolv.conf is not ours
	}
	var unbound error
	if p.container {
		unbound = platform.ErrNoBinding
	}
	return features.All(features.Backends{
		Net:         netif.Kernel{},
		Shared:      p.container,
		Router:      p.router,
		Held:        p.guard.Held,
		Names:       p.names,
		Gateways:    p.gateways,
		Maintenance: p.maintenance.Work,
		Drained:     p.maintenance.SetDrained,
		BMP:         p.bmp,
		DHCP:        p.leases,
		System:      sys,
		Backup:      p.backups,
		Telemetry:   telemetry.Feature{Exporter: exporter, Scrape: p.scrape},
		Guest:       p.guest.Configure,
		DHCPRelay:   p.dhcp.Configure,
		LLDP:        p.lldp.Configure,
		NAT64:       p.nat64,
		Classes:     qos.New(netif.Kernel{}, nft.Exec, p.links.NameClasses),
		DNS:         dnsfeature.Feature{Configure: p.dns.Configure, Fits: p.dns.Fits, Unbound: unbound},
		VRRP:        p.vrrp.Configure,
		SpeedTest:   speedfeature.Feature{Configure: p.speed.Configure, Hold: p.speed.Hold},
		DynamicDNS:  p.dynamicDNS.Configure,
		SFlow:       sflowfeature.New(netif.Kernel{}.Links, nft.Exec, p.sflow.Configure),
	}, p.firewall, p.nat)
}

// connect lets parts change the configuration of others when something happens.
func (p *parts) connect(ctx context.Context) {
	reapply := func(problem string) func() {
		return func() {
			if err := p.engine.Reapply(ctx); err != nil {
				p.log.Error(problem, "error", err)
			}
		}
	}
	p.gateways.Changed = func(ctx context.Context) error { return p.engine.ReapplyFeature(ctx, routing.Feature{}.Name()) }
	p.names.Changed = reapply("cannot use the new address of a server")
	p.leases.Changed = reapply("cannot use the name servers from DHCP")
}

// zoneFiles lists the contents of all zones for a backup. They have no secrets: keys are in
// the configuration only.
func (p *parts) zoneFiles() ([]backup.File, error) {
	l, err := p.dns.All()
	out := make([]backup.File, 0, len(l))
	for _, z := range l {
		note := "sent by " + z.User
		if len(z.Edited) > 0 {
			note = "changed by " + z.User + ". Since the zone was sent: " + strings.Join(z.Edited, ", ")
		}
		out = append(out, backup.File{
			Path: z.File(), Name: z.Zone + " on " + z.Server, SHA256: z.SHA256, User: z.User, Time: z.Time, Note: note,
			Read: func(version int) (string, error) { return p.dns.Text(z.Stored, version) },
		})
	}
	return out, err
}

// hideSecrets prepares a configuration for a backup.
func (p *parts) hideSecrets(text string) (string, error) {
	c := config.New(p.engine.Running().Schema)
	err := c.ParseText(text)
	return config.Text(c, config.Options{HideSecrets: true}), err
}
