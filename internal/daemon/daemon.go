// Package daemon assembles the management daemon.
package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/jvoss/axion/internal/api"
	"github.com/jvoss/axion/internal/auth"
	"github.com/jvoss/axion/internal/bird"
	"github.com/jvoss/axion/internal/engine"
	"github.com/jvoss/axion/internal/features"
	"github.com/jvoss/axion/internal/features/firewall"
	"github.com/jvoss/axion/internal/features/system"
	"github.com/jvoss/axion/internal/image"
	"github.com/jvoss/axion/internal/netif"
	"github.com/jvoss/axion/internal/platform"
)

// Paths of the running system.
const (
	Socket     = "/run/axion/api.sock"
	runDir     = "/run/axion"
	configDir  = "/config"
	assetsDir  = "/usr/share/axion"
	birdDir    = "/run/bird"
	resolvConf = "/run/resolv/resolv.conf"
	liveBundle = "/run/live/axion.img"
	configLost = "/run/axion/config-lost" // created by the initramfs

	keepCommits   = 50
	confirmPeriod = 2 * time.Minute
)

// Run runs the daemon until ctx ends or it fails.
func Run(ctx context.Context, version string, log *slog.Logger) error {
	// Trade a little CPU for memory: the daemon is idle most of the time.
	debug.SetGCPercent(30)

	key, err := platform.Key(filepath.Join(assetsDir, "release.pub"))
	if err != nil {
		return err
	}
	machine := &platform.Machine{
		Version: version, Proc: "/proc", Sys: "/sys", Dev: "/dev", Work: runDir,
		Assets: filepath.Join(assetsDir, "boot"), Bundle: liveBundle, Commits: filepath.Join(configDir, "commits"),
	}
	machine.SlotSet = &image.Slots{
		Running: platform.Cmdline("/proc", "axion.slot"), Key: key, Open: machine.OpenSlot, Env: platform.Env{Machine: machine},
	}

	cert, fingerprint, err := api.Certificate(filepath.Join(configDir, "tls.pem"))
	if err != nil {
		return err
	}
	server := &api.Server{Status: netif.Kernel{}, Platform: machine, Log: log, Fingerprint: fingerprint}
	router := bird.Daemon{Socket: filepath.Join(birdDir, "bird.ctl"), Config: filepath.Join(birdDir, "bird.conf"), StartTimeout: 20 * time.Second}
	fw := &firewall.Feature{Run: firewall.Exec}
	server.Routing, server.Firewall = router, fw
	remote := &api.Listeners{Log: log, TLS: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}}

	store := engine.DirStore{Dir: machine.Commits, Keep: keepCommits}
	e, err := engine.New(store, log, features.All(features.Backends{
		Net: netif.Kernel{}, Router: router,
		System: system.Feature{ResolvConf: resolvConf, API: remote, SetHostname: func(s string) error { return syscall.Sethostname([]byte(s)) }},
	}, fw)...)
	if err != nil {
		return err
	}
	server.Engine, server.Auth = e, auth.New(e.Running)
	handler := server.Handler()
	remote.Server = api.HTTPServer(handler, log)

	recovery := platform.Cmdline("/proc", "axion.recovery") != ""
	if recovery {
		log.Warn("recovery mode: the saved configuration is not applied")
	}
	bootErr := e.Boot(ctx, recovery)
	if _, err := os.Stat(configLost); err == nil {
		bootErr = errors.Join(errors.New("the configuration partition is not usable, changes will be lost"), bootErr)
	}
	if bootErr != nil {
		log.Error("startup configuration has problems", "error", bootErr)
	}

	local, err := listenLocal()
	if err != nil {
		return err
	}
	errs := make(chan error, 1)
	go func() { errs <- api.HTTPServer(api.Local(handler), log).Serve(local) }()
	log.Info("ready", "version", version, "slot", machine.SlotSet.Running)

	if !recovery {
		go confirmSlot(ctx, machine, router, bootErr, log)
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

func listenLocal() (net.Listener, error) {
	if err := os.Remove(Socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// The directory is only accessible to root, so there is no window before
	// the chmod.
	l, err := net.Listen("unix", Socket)
	if err != nil {
		return nil, err
	}
	return l, os.Chmod(Socket, 0o600)
}

// confirmSlot keeps a new system image if the router works with it, and
// returns to the previous one otherwise.
func confirmSlot(ctx context.Context, m *platform.Machine, router bird.Daemon, bootErr error, log *slog.Logger) {
	ok, err := m.SlotSet.Confirmed()
	if ok {
		return
	}
	if err == nil {
		err = bootErr
	}
	for end := time.Now().Add(confirmPeriod); err == nil; {
		if err = router.Ping(ctx); err == nil {
			if err = m.SlotSet.Confirm(); err == nil {
				log.Info("new system image confirmed", "slot", m.SlotSet.Running)
				return
			}
		}
		if time.Now().Before(end) {
			err = nil
		}
		time.Sleep(time.Second)
	}
	log.Error("new system image does not work, returning to the previous one", "error", err)
	if err := m.Reboot(); err != nil {
		log.Error(fmt.Sprintf("reboot failed: %v", err))
	}
}
