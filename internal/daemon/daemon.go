// Package daemon assembles the management daemon.
package daemon

import (
	"context"
	"errors"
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
	"github.com/routedbits/axion/internal/guest"
	"github.com/routedbits/axion/internal/health"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/platform"
	"github.com/routedbits/axion/internal/relay"
	"github.com/routedbits/axion/internal/sshd"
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

	p, err := build(version, buffer, log, container, exit)
	if err != nil {
		return err
	}
	p.guard.Load()
	p.connect(ctx)
	go p.report("DHCP will not work", func() error { return p.leases.Run(ctx) }) // boot needs it

	// The firewall is applied first. Nobody can log in locally before all of it is.
	healthy := p.boot(ctx)
	local, err := listenLocal()
	if err != nil {
		return err
	}
	errs := make(chan error, 1)
	go func() { errs <- api.HTTPServer(api.Local(p.handler), log).Serve(local) }()
	p.start(ctx)
	log.Info("ready", "version", version, "slot", p.machine.Slot)
	if healthy != nil {
		go p.confirm(ctx, healthy)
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

// report logs why something has ended that should run all the time.
func (p *parts) report(problem string, run func() error) {
	if err := run(); err != nil {
		p.log.Error(problem, "error", err)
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
		// Above all, the router must not stay without its firewall.
		go func() {
			if p.retry(ctx) {
				applied.Store(true)
				p.log.Info("the configuration is applied completely now")
			}
		}()
	}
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

// retry applies the configuration until that works, or returns false once ctx ends.
func (p *parts) retry(ctx context.Context) bool {
	t := time.NewTicker(bootRetry)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
		}
		if p.engine.Reapply(ctx) == nil {
			return true
		}
	}
}

// start runs everything that works in the background.
func (p *parts) start(ctx context.Context) {
	go p.links.Run(ctx)
	go p.report("new network cards will not be noticed", func() error {
		return netif.WatchCards(ctx, func(names []string) { p.newCards(ctx, names) })
	})
	go p.watch.Run(ctx)
	go p.clock.Run(ctx)
	go p.names.Run(ctx)
	go p.cpu.Run(ctx)
	go p.gateways.Run(ctx)
	go p.certificates.Run(ctx)
	go p.backups.Run(ctx)
	if p.container {
		// Whoever runs the container limits its memory, and the pressure is
		// that of the whole host.
		p.guard.Unavailable("a container has the memory that its host gives it")
		return
	}
	go p.guard.Run(ctx)
	go p.guest.Run(ctx)
	for _, dev := range guest.Buttons("/sys", "/dev") {
		go func() {
			if err := guest.WatchButton(ctx, dev, p.log, p.machine.PowerOff); err != nil {
				p.log.Warn("the power button does nothing", "error", err)
			}
		}()
	}
}

// newCards configures network cards that have appeared.
func (p *parts) newCards(ctx context.Context, names []string) {
	p.log.Info("new network cards", "names", names)
	if !p.container {
		nameCards(p.engine, p.log)
	} else if err := netif.DemoteDefaultRoutes(); err != nil { // the runtime has set it again
		p.log.Error("the default route of the container runtime may take precedence", "error", err)
	}
	if err := p.engine.Reapply(ctx); err != nil {
		p.log.Error("cannot configure everything", "error", err)
	}
}

// confirm keeps new software if it is healthy, or goes back to the old one.
func (p *parts) confirm(ctx context.Context, healthy func(context.Context) error) {
	if settle(ctx, p.machine, healthy, confirmPeriod, p.log) {
		return
	}
	if err := p.machine.Reboot(); err != nil {
		p.log.Error("reboot failed", "error", err)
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
