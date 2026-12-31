// Package daemon assembles the management daemon.
package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"github.com/routedbits/axion/internal/clock"
	"github.com/routedbits/axion/internal/features/nat"
	"github.com/routedbits/axion/internal/features/routing"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/vrf"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/backup"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/certs"
	"github.com/routedbits/axion/internal/cli"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/collector"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/cpu"
	"github.com/routedbits/axion/internal/dhcp"
	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/features"
	"github.com/routedbits/axion/internal/features/firewall"
	"github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/features/telemetry"
	"github.com/routedbits/axion/internal/gateway"
	"github.com/routedbits/axion/internal/guest"
	"github.com/routedbits/axion/internal/health"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/memguard"
	"github.com/routedbits/axion/internal/names"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/platform"
	"github.com/routedbits/axion/internal/privileged"
	"github.com/routedbits/axion/internal/probe"
	"github.com/routedbits/axion/internal/relay"
	"github.com/routedbits/axion/internal/sshd"
	export "github.com/routedbits/axion/internal/telemetry"
)

// Paths of the running system.
const (
	bootRetry  = 30 * time.Second
	Socket     = "/run/axion/api.sock"
	runDir     = "/run/axion"
	configDir  = "/config"
	assetsDir  = "/usr/share/axion"
	birdDir    = "/run/bird"
	resolvConf = "/run/resolv/resolv.conf"
	liveBundle = "/run/live/axion.img"
	syslogFile = runDir + "/log"

	// rootDir belongs to root. The initramfs writes there what it has found.
	rootDir    = "/run/axion-system"
	rootSocket = rootDir + "/root.sock"
	configLost = rootDir + "/config-lost"

	keepCommits   = 50
	confirmPeriod = 2 * time.Minute
	memoryLimit   = 64 << 20 // soft: the garbage collector works harder beyond
)

// Run runs the daemon until ctx ends or it fails. It needs no root.
func Run(ctx context.Context, version string, container bool) error {
	unix.Umask(0o077)
	buffer := logs.NewBuffer(logs.DefaultSize)
	if container {
		return run(ctx, version, buffer, slog.New(logs.Handler(buffer, os.Stdout)), true)
	}
	log := slog.New(logs.Handler(buffer, nil))
	go func() {
		if err := logs.ReadKernel(ctx, "/dev/kmsg", buffer); err != nil {
			log.Error("kernel messages will be missing", "error", err)
		}
	}()
	return run(ctx, version, buffer, log, false)
}

func run(ctx context.Context, version string, buffer *logs.Buffer, log *slog.Logger, container bool) error {
	ctx, exit := context.WithCancel(ctx)
	defer exit()
	collectSyslog(ctx, buffer, log)
	health.RecordCrashes(filepath.Join(runDir, "crash"), log)
	outbound.Install()
	// Trade a little CPU for memory: the daemon is idle most of the time.
	debug.SetGCPercent(30)
	debug.SetMemoryLimit(memoryLimit)

	machine := &platform.Machine{
		System: privileged.Dial(rootSocket), Version: version, Slot: slot(container), Container: container, Proc: "/proc", Sys: "/sys",
		Assets: filepath.Join(assetsDir, "boot"),
	}

	cert, fingerprint, err := api.Certificate(filepath.Join(configDir, "tls.pem"))
	if err != nil {
		return err
	}
	monitor := netif.NewMonitor(netif.Kernel{})
	server := &api.Server{Status: monitor, Platform: machine, Log: log, Fingerprint: fingerprint}
	router := bird.Daemon{Socket: filepath.Join(birdDir, "bird.ctl"), Config: filepath.Join(birdDir, "bird.conf"), StartTimeout: 20 * time.Second}
	fw, translation := firewall.New(nft.Exec), nat.New(nft.Exec)
	server.Routing, server.Firewall, server.NAT = router, fw, translation
	watch := &health.Monitor{Proc: "/proc", PIDFile: filepath.Join(birdDir, "bird.pid"), Log: log, Exit: exit, Watchdog: "/dev/watchdog",
		Checks: map[string]func(context.Context) error{health.Bird: router.Ping, health.Axion: answers(client.Unix(Socket))}}
	if container {
		watch.Watchdog, watch.NoRestart = "", platform.ErrContainer
	}
	store := engine.DirStore{Dir: filepath.Join(configDir, "commits"), Keep: keepCommits}
	backups := &backup.Manager{Dir: configDir, Log: log, History: store.List, Key: func() (ssh.Signer, error) { return sshd.HostKey(filepath.Join(configDir, "backup.key")) }}
	certificates := &certs.Manager{Dir: filepath.Join(configDir, "acme"), Log: log, HTTP: http.DefaultClient, Cloudflare: certs.CloudflareAPI,
		DialDNS: func(ctx context.Context, network, server string) (net.Conn, error) {
			return outbound.Dialer().DialContext(ctx, network, net.JoinHostPort(server, "53"))
		},
		Listen: func(ctx context.Context) (net.Listener, error) {
			return api.ListenOn(ctx, strconv.Itoa(system.ChallengePort))
		}}
	var e *engine.Engine // follows
	guard := &memguard.Guard{
		Proc: "/proc", File: filepath.Join(runDir, "memory.json"), Log: log, Reboot: machine.Reboot,
		Events: "/sys/fs/cgroup/bird/memory.events",
		PID:    func() int { return watch.PID(health.Bird) },
		Apply:  func(ctx context.Context) error { return e.Reapply(ctx) },
	}
	guard.Load()
	ntp := &clock.Client{Log: log, Kernel: clock.System{}, Lookup: outbound.Resolver.LookupHost,
		Dial: func(ctx context.Context, instance, network, address string) (net.Conn, error) {
			return outbound.DialerIn(vrf.Device(instance)).DialContext(ctx, network, address)
		}}
	processors := &cpu.Meter{Proc: "/proc", Container: container}
	server.CPU = processors
	if container {
		ntp.Unavailable = "a container has the clock of its host"
	}
	host := &guest.Agent{Sys: "/sys", Dev: "/dev", Proc: "/proc", Log: log, Machine: guest.Machine{
		Identity: func() (guest.Identity, error) {
			i, err := machine.Info()
			return guest.Identity{Hostname: i.Hostname, Version: i.Version, Kernel: i.Kernel}, err
		},
		Links: monitor.Links, Reboot: machine.Reboot, PowerOff: machine.PowerOff, Freeze: machine.Freeze, Thaw: machine.Thaw,
	}}
	if container {
		host.Unavailable = "a container is not a virtual machine"
	}
	gateways := gateway.New(log)
	server.Gateways = gateways
	var logins *auth.Authenticator // follows
	sources := collector.Sources{Sources: func() ([]auth.Source, uint64) { return logins.Sources() }, Status: monitor, Routing: router, Firewall: fw, NAT: translation, Platform: machine, Health: watch, Memory: guard, Clock: ntp, CPU: processors, Gateways: gateways, Logs: buffer, Certificates: certificates, Backups: backups, Log: log}
	server.Health, server.Logs, server.Collect, server.Probe, server.Resolver = watch, buffer, sources.Collect, probe.Run, outbound.Resolver
	exporter := &export.Exporter{Buffer: buffer, Collect: sources.Collect, Log: log}
	scrape := &api.Listeners{Log: log, Server: api.HTTPServer(server.MetricsHandler(), log)}
	remote := &api.Listeners{Log: log, TLS: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}}

	remote.Certificates, scrape.Certificates = certificates.Get, certificates.Get
	server.Certificates, server.Backups, server.Memory, server.Clock, server.Guest = certificates, backups, guard, ntp, host

	hostKey, err := sshd.HostKey(filepath.Join(configDir, "ssh_host_key"))
	if err != nil {
		return err
	}
	server.SSHFingerprint = ssh.FingerprintSHA256(hostKey.PublicKey())
	shell := &sshd.Server{Key: hostKey, Log: log}

	servers := names.New(log, outbound.Resolver.LookupNetIP)
	var nameServers func([]string)
	if container {
		server.LastResorts = netif.LastResorts
		nameServers = outbound.SetServers // its /etc/resolv.conf is not ours
	}
	leases := &dhcp.Manager{Net: netif.Kernel{}, Socket: filepath.Join(runDir, "dhcp.sock"), Log: log}
	server.DHCP = leases
	e, err = engine.New(backup.Store{Store: store, Saved: backups.Saved}, log, features.All(features.Backends{
		Net: netif.Kernel{}, DHCP: leases, Shared: container, Router: router, Held: guard.Held, Names: servers, Gateways: gateways, BMP: &relay.Relay{Log: log, Sessions: peers(router)}, Backup: backups, Guest: host.Configure,
		System:    system.Feature{ResolvConf: resolvConf, API: remote, SSH: shell, SetHostname: machine.SetHostname, SetDomain: machine.SetDomain, SetDevice: outbound.SetDevice, SetNameServers: nameServers, SetCertificates: certificates.Configure, SetMemoryProtection: guard.Configure, SetNTP: ntp.Configure},
		Telemetry: telemetry.Feature{Exporter: exporter, Scrape: scrape},
	}, fw, translation)...)
	if err != nil {
		return err
	}
	backups.Hide = func(text string) (string, error) {
		c := config.New(e.Running().Schema)
		err := c.ParseText(text)
		return config.Text(c, config.Options{HideSecrets: true}), err
	}
	gateways.Changed = func(ctx context.Context) error { return e.ReapplyFeature(ctx, routing.Feature{}.Name()) }
	servers.Changed = func() {
		if err := e.Reapply(ctx); err != nil {
			log.Error("cannot use the new address of a server", "error", err)
		}
	}
	leases.Changed = func() {
		if err := e.Reapply(ctx); err != nil {
			log.Error("cannot use the name servers from DHCP", "error", err)
		}
	}
	go func() {
		if err := leases.Run(ctx); err != nil {
			log.Error("DHCP will not work", "error", err)
		}
	}()
	logins = auth.New(e.Running)
	server.Engine, server.Auth = e, logins
	shell.Auth, shell.Serve = server.Auth, commandLine(server.Auth)
	handler := server.Handler()
	remote.Server = api.HTTPServer(handler, log)

	recovery := platform.Cmdline("/proc", "axion.recovery") != ""
	if recovery {
		log.Warn("recovery mode: the saved configuration is not applied")
	}
	if container {
		if err := seed(e); err != nil {
			log.Error("the startup configuration is not usable", "file", startupConf, "error", err)
		}
	} else {
		nameCards(e, log)
	}
	bootErr := e.Boot(ctx, recovery)
	var applied atomic.Bool // later attempts count too
	applied.Store(bootErr == nil)
	var lost error
	if _, err := os.Stat(configLost); err == nil {
		lost = errors.New("the configuration partition is not usable, changes will be lost")
		log.Error("startup configuration has problems", "error", lost)
	}
	if bootErr != nil {
		log.Error("startup configuration has problems", "error", bootErr)
		// Above all, the router must not stay without its firewall.
		go func() {
			for t := time.NewTicker(bootRetry); ; {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
				if e.Reapply(ctx) == nil {
					applied.Store(true)
					log.Info("the configuration is applied completely now")
					return
				}
			}
		}()
	}

	go monitor.Run(ctx)
	go func() {
		err := netif.WatchCards(ctx, func(names []string) {
			log.Info("new network cards", "names", names)
			if !container {
				nameCards(e, log)
			} else if err := netif.DemoteDefaultRoutes(); err != nil { // the runtime has set it again
				log.Error("the default route of the container runtime may take precedence", "error", err)
			}
			if err := e.Reapply(ctx); err != nil {
				log.Error("cannot configure everything", "error", err)
			}
		})
		if err != nil {
			log.Error("new network cards will not be noticed", "error", err)
		}
	}()

	local, err := listenLocal()
	if err != nil {
		return err
	}
	errs := make(chan error, 1)
	go func() { errs <- api.HTTPServer(api.Local(handler), log).Serve(local) }()
	go watch.Run(ctx)
	go ntp.Run(ctx)
	go processors.Run(ctx)
	go servers.Run(ctx)
	go gateways.Run(ctx)
	if container {
		// Whoever runs the container limits its memory, and the pressure is
		// that of the whole host.
		guard.Unavailable("a container has the memory that its host gives it")
	} else {
		go guard.Run(ctx)
	}
	if !container {
		go host.Run(ctx)
		for _, dev := range guest.Buttons("/sys", "/dev") {
			go func() {
				if err := guest.WatchButton(ctx, dev, log, machine.PowerOff); err != nil {
					log.Warn("the power button does nothing", "error", err)
				}
			}()
		}
	}
	go certificates.Run(ctx)
	go backups.Run(ctx)
	log.Info("ready", "version", version, "slot", machine.Slot)

	if !recovery {
		go func() {
			healthy := func(ctx context.Context) error {
				if !applied.Load() {
					return errors.Join(lost, bootErr)
				}
				return errors.Join(lost, router.Ping(ctx))
			}
			if !settle(ctx, machine, healthy, confirmPeriod, log) {
				if err := machine.Reboot(); err != nil {
					log.Error("reboot failed", "error", err)
				}
			}
		}()
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-errs:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// commandLine serves users who have logged in with SSH.
func commandLine(a *auth.Authenticator) func(context.Context, *sshd.Session) error {
	return func(ctx context.Context, s *sshd.Session) error {
		token := a.Open(s.User, s.Credential, auth.Origin{Service: auth.SSH, From: s.From})
		defer a.Logout(token)
		c := client.Unix(Socket)
		c.SetToken(token)
		switch {
		case s.Command == "" && s.Terminal:
			return cli.Interact(ctx, c, s, nil)
		case s.Terminal:
			return cli.Command(ctx, c, s, s.Command, nil)
		}
		sh := &cli.Shell{Client: c, Out: s, In: s, Confirm: func(string) bool { return true }}
		if s.Command == "" {
			return sh.Script(ctx, s)
		}
		return sh.Run(ctx, s.Command)
	}
}

// peers tells the BMP relay about BGP sessions.
func peers(router bird.Daemon) func(context.Context) ([]relay.Peer, error) {
	return func(ctx context.Context) ([]relay.Peer, error) {
		l, err := router.Sessions(ctx)
		var out []relay.Peer
		for _, s := range l {
			address, err := netip.ParseAddr(s.Neighbor)
			if err != nil {
				continue // a range that waits for neighbors
			}
			id, _ := netip.ParseAddr(s.PeerID) // missing if it is down
			out = append(out, relay.Peer{Instance: s.Instance, Key: relay.Key{Address: address.WithZone(""), AS: s.PeerAS, ID: id}})
		}
		return out, err
	}
}

// answers checks that this process still does its work, through its front door.
func answers(c *client.Client) func(context.Context) error {
	return func(ctx context.Context) error {
		_, err := client.Get[api.Banner](ctx, c, "/v1/banner", nil)
		return err
	}
}

// collectSyslog receives the messages of other programs, first of all BIRD.
func collectSyslog(ctx context.Context, buffer *logs.Buffer, log *slog.Logger) {
	go func() {
		if err := logs.ListenSyslog(ctx, syslogFile, buffer); err != nil {
			log.Error("messages of other programs will be missing", "error", err)
		}
	}()
}

// nameCards must run before any interface is configured.
func nameCards(e *engine.Engine, log *slog.Logger) {
	saved, err := e.At(0)
	if err != nil {
		log.Warn("cannot read the saved configuration to reserve interface names", "error", err)
	}
	reserved := func(name string) bool { return err != nil || saved.Entry("interfaces", name) != nil }
	if err := netif.NameCards("/sys", filepath.Join(configDir, "cards.json"), reserved); err != nil {
		log.Error("interface names may have changed", "error", err)
	}
}

func listenLocal() (net.Listener, error) {
	if err := os.Remove(Socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// The umask leaves no window before the chmod.
	l, err := net.Listen("unix", Socket)
	if err != nil {
		return nil, err
	}
	return l, os.Chmod(Socket, 0o600)
}
