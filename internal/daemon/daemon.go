// Package daemon assembles the management daemon.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/cli"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/guest"
	"github.com/routedbits/axion/internal/health"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/platform"
	"github.com/routedbits/axion/internal/relay"
	"github.com/routedbits/axion/internal/sshd"
	"github.com/routedbits/axion/internal/supervise"
)

// Paths of the running system.
const (
	bootRetry  = 30 * time.Second
	Socket     = "/run/axion/api.sock"
	runDir     = "/run/axion"
	configDir  = "/config"
	assetsDir  = "/usr/share/axion"
	birdDir    = "/run/bird"
	dnsDir     = "/run/axion-dns" // belongs to root, unlike runDir; in memory on machines
	groupsDir  = "/sys/fs/cgroup"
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
	return run(ctx, version, buffer, slog.New(logs.Handler(buffer, nil)), false)
}

func run(ctx context.Context, version string, buffer *logs.Buffer, log *slog.Logger, container bool) error {
	ctx, exit := context.WithCancel(ctx)
	defer exit()
	slog.SetDefault(log)
	tasks := &supervise.Supervisor{Log: log, Exit: exit}
	collectLogs(ctx, tasks, buffer, container)
	health.RecordCrashes(filepath.Join(runDir, "crash"), log)
	outbound.Install()
	// Trade a little CPU for memory: the daemon is idle most of the time.
	debug.SetGCPercent(30)
	debug.SetMemoryLimit(memoryLimit)

	p, err := build(version, buffer, log, tasks, container, exit)
	if err != nil {
		return err
	}
	tasks.Again = func() {
		select {
		case p.again <- struct{}{}:
		default: // it is about to be
		}
	}
	cmdline := func(name string) string { return platform.Cmdline("/proc", name) }
	if !container && leave(p.machine, cmdline, p.engine.Usable, log) {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Minute):
			log.Error("the machine does not restart, new system image stays")
		}
	}
	p.guard.Load()
	p.maintenance.Load()
	p.connect(ctx)
	tasks.Go(ctx, supervise.Part{Name: "dhcp", Help: "DHCP client leases", Run: p.leases.Run}) // boot needs it

	// The firewall is applied first. Nobody can log in locally before all of it is.
	healthy := p.boot(ctx)
	local, err := listenLocal()
	if err != nil {
		return err
	}
	errs := make(chan error, 1)
	// essential: without it nobody can manage the router, so the daemon starts anew
	go func() { errs <- api.HTTPServer(api.Local(p.handler), log).Serve(local) }()
	p.trial.Store(healthy != nil)
	p.start(ctx)
	log.Info("ready", "version", version, "slot", p.machine.Slot)
	if i, err := p.machine.Info(); err == nil && i.Failed != nil {
		log.Warn("a new version was not kept", "version", i.Failed.Version, "slot", i.Failed.Slot, "started", i.Failed.Time, "reason", i.Failed.Reason)
	}
	if healthy != nil {
		// essential: if this fails, new software must not be kept
		go p.confirm(ctx, healthy)
	}
	select {
	case <-ctx.Done():
		if container { // elsewhere, the daemon comes back
			p.vrrp.GiveUp()
		}
		return nil
	case err := <-errs:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// boot applies the saved configuration. It returns what tells whether this
// software works, or nil in recovery mode, which proves nothing.
func (p *parts) boot(ctx context.Context) (healthy func(context.Context) error) {
	recovery := platform.Cmdline("/proc", "axion.recovery") != ""
	if recovery {
		p.log.Warn("recovery mode: the saved configuration is not applied")
	}
	if p.container {
		if err := seed(p.engine); err != nil {
			p.log.Error("the startup configuration is not usable", "file", startupConf, "error", err)
		}
	} else {
		nameCards(p.engine, p.log)
	}
	bootErr := p.engine.Boot(ctx, recovery)
	var applied atomic.Bool // later attempts count too
	applied.Store(bootErr == nil)
	var lost error
	if _, err := os.Stat(configLost); err == nil {
		lost = errors.New("the configuration partition is not usable, changes will be lost")
		p.log.Error("startup configuration has problems", "error", lost)
	}
	if bootErr != nil {
		p.log.Error("startup configuration has problems", "error", bootErr)
	}
	// Above all, the router must not stay without its firewall.
	failed := bootErr != nil
	p.tasks.Go(ctx, supervise.Part{Name: "configuration", Help: "Reapplies the configuration after a failure", Run: supervise.Loop(func(ctx context.Context) {
		repair(ctx, p.again, failed, bootRetry, func(ctx context.Context) error {
			if !p.container {
				nameCards(p.engine, p.log) // new ones may have been missed
			}
			err := p.engine.Reapply(ctx)
			if err == nil && !applied.Swap(true) {
				p.log.Info("the configuration is applied completely now")
			}
			return err
		})
	})})
	if recovery {
		return nil
	}
	return func(ctx context.Context) error {
		if !applied.Load() {
			return errors.Join(lost, bootErr)
		}
		return errors.Join(lost, p.router.Ping(ctx))
	}
}

// repair applies the configuration when it is asked to, and tries until that works.
func repair(ctx context.Context, wanted <-chan struct{}, failed bool, pause time.Duration, apply func(context.Context) error) {
	for {
		var retry <-chan time.Time
		if failed {
			retry = time.After(pause)
		}
		select {
		case <-ctx.Done():
			return
		case <-wanted:
		case <-retry:
		}
		done := supervise.Busy(ctx)
		failed = apply(ctx) != nil
		done()
	}
}

// start runs everything that works in the background.
func (p *parts) start(ctx context.Context) {
	run := func(name, help string, f func(context.Context)) {
		p.tasks.Go(ctx, supervise.Part{Name: name, Help: help, Run: supervise.Loop(f)})
	}
	p.tasks.Go(ctx, supervise.Part{Name: "network-cards", Help: "Detects new network cards", Run: func(ctx context.Context) error {
		return netif.WatchCards(ctx, func(names []string) { p.newCards(ctx, names) })
	}})
	run("interfaces", "Interface rates and state changes", p.links.Run)
	run("pluggables", "Monitors pluggable modules", p.links.RunModules)
	run("watchdog", "Watchdog for the management daemon and the machine", p.watch.Run)
	run("bird-watchdog", "Watchdog for BIRD", p.watch.RunBird)
	run("ntp", "NTP client", p.clock.Run)
	run("cpu", "Measures CPU usage", p.cpu.Run)
	run("server-names", "Resolves the names of configured servers", p.names.Run)
	run("gateway-checks", "Gateway checks of static routes", p.gateways.Run)
	p.tasks.Go(ctx, supervise.Part{Name: "dns", Help: "Manages the DNS servers", Run: p.dns.Run})
	run("maintenance", "Time limit of maintenance mode", p.maintenance.Run)
	run("lldp", "LLDP", p.lldp.Run)
	run("vrrp", "VRRP", p.vrrp.Run)
	run("nat64", "Removes inactive NAT64 clients", p.nat64s.Run)
	run("sflow", "sFlow", p.sflow.Run)
	run("speed-test", "Throughput test server", p.speed.Run)
	run("certificates", "Obtains and renews TLS certificates", p.certificates.Run)
	run("dynamic-dns", "Dynamic DNS", p.dynamicDNS.Run)
	run("backup", "Backup of the configuration to git", p.backups.Run)
	if p.container {
		// Whoever runs the container limits its memory, and the pressure is
		// that of the whole host.
		p.guard.Unavailable("a container has the memory that its host gives it")
		return
	}
	run("memory-protection", "Memory protection", p.guard.Run)
	if guest.Channel("/sys", "/dev") != "" {
		run("guest-agent", "QEMU guest agent", p.guest.Run)
	}
	for i, dev := range guest.Buttons("/sys", "/dev") {
		name := fmt.Sprintf("power-button:%d", i)
		p.tasks.Go(ctx, supervise.Part{Name: name, Help: "Power button of the virtual machine", Run: func(ctx context.Context) error {
			return guest.WatchButton(ctx, dev, p.logOf(name), p.machine.PowerOff)
		}})
	}
}

// newCards configures network cards that have appeared.
func (p *parts) newCards(ctx context.Context, names []string) {
	defer supervise.Busy(ctx)()
	log := p.logOf("network-cards")
	log.Info("new network cards", "names", names)
	if !p.container {
		nameCards(p.engine, log)
	} else if err := netif.DemoteDefaultRoutes(); err != nil { // the runtime has set it again
		log.Error("the default route of the container runtime may take precedence", "error", err)
	}
	if err := p.engine.Reapply(ctx); err != nil {
		log.Error("cannot configure everything", "error", err)
	}
}

// confirm keeps new software if it is healthy, or goes back to the old one.
func (p *parts) confirm(ctx context.Context, healthy func(context.Context) error) {
	if prove(ctx, p.machine, healthy, confirmPeriod, p.log) && ctx.Err() == nil {
		p.trial.Store(false)
	}
}

// commandLine serves users who have logged in with SSH.
func commandLine(a *auth.Authenticator) func(context.Context, *sshd.Session) error {
	return func(ctx context.Context, s *sshd.Session) error {
		token := a.OpenOver(s.Link, s.User, s.Credential, auth.Origin{Service: auth.SSH, From: s.From})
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
		run := func() error { return sh.Run(ctx, s.Command) }
		if s.Command == "" {
			run = func() error { return sh.Script(ctx, s) }
		}
		err := run()
		var ended auth.EndedError
		if _, over := a.Look(token); errors.As(over, &ended) {
			return cli.Because(err, ended)
		}
		return err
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

// collectLogs receives the messages of other programs, first of all BIRD, and those of
// the kernel. A container does not see the latter.
func collectLogs(ctx context.Context, tasks *supervise.Supervisor, buffer *logs.Buffer, container bool) {
	tasks.Go(ctx, supervise.Part{Name: "syslog", Help: "Receives log messages of other programs", Run: func(ctx context.Context) error {
		return logs.ListenSyslog(ctx, syslogFile, buffer)
	}})
	if container {
		return
	}
	again := false
	tasks.Go(ctx, supervise.Part{Name: "kernel-log", Help: "Reads kernel messages", Run: func(ctx context.Context) error {
		onlyNew := again
		again = true
		return logs.ReadKernel(ctx, "/dev/kmsg", onlyNew, buffer)
	}})
}

// nameCards must run before any interface is configured.
func nameCards(e *engine.Engine, log *slog.Logger) {
	saved, err := e.At(0)
	if err != nil {
		log.Warn("cannot read the saved configuration to reserve interface names", "error", err)
	}
	reserved := func(name string) bool { return err != nil || interfaces.Uses(saved, name) }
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
