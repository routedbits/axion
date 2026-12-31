package daemon

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/netif"
)

const (
	// startupConf is the first configuration of a container. The daemon may
	// not be able to read it, so it gets a copy.
	startupConf = configDir + "/startup.conf"
	startupCopy = runDir + "/startup.conf"
	// networkSysctls holds the settings that belong to the network namespace.
	// All others belong to the host and must not be touched.
	networkSysctls = "/etc/sysctl.d/network.conf"

	minimalBirdConf = "log syslog all;\nrouter id 0.0.0.1;\nprotocol device { }\n"
)

// Container runs the whole router as the first process of a container: what
// init does on a machine, and the daemon.
func Container(ctx context.Context) error {
	ctx, stop := context.WithCancel(ctx)
	var services sync.WaitGroup
	defer services.Wait()
	defer stop()

	log := slog.New(logs.Handler(logs.NewBuffer(4<<10), os.Stdout))
	if out, err := exec.CommandContext(ctx, "sysctl", "-q", "-p", networkSysctls).CombinedOutput(); err != nil {
		log.Warn("cannot change all network settings, the container needs more privileges to forward packets", "output", string(out))
	}
	if err := netif.DemoteDefaultRoutes(); err != nil {
		log.Warn("the default route of the container runtime may take precedence over those of this router", "error", err)
	}
	if err := prepareBird(); err != nil {
		return err
	}
	if err := os.MkdirAll(rootDir, 0o700); err != nil {
		return err
	}
	services.Go(func() {
		supervise(ctx, log, time.Second, "bird", birdArguments)
	})
	return root(ctx, log, stop)
}

// prepareBird creates the directory that BIRD shares with the daemon.
func prepareBird() error {
	u, err := user.Lookup("bird")
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return err
	}
	// Left by a container that was killed. The kernel has nothing of it any more.
	if err := os.Remove(filepath.Join(birdDir, "bird.pid")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return errors.Join(
		os.MkdirAll(birdDir, 0o770),
		os.Chown(birdDir, 0, gid),
		os.Chmod(birdDir, 0o770|fs.ModeSetgid),
		os.WriteFile(filepath.Join(birdDir, "bird.conf"), []byte(minimalBirdConf), 0o640),
	)
}

// birdArguments are those for the next start of BIRD.
func birdArguments() []string {
	pid := filepath.Join(birdDir, "bird.pid")
	args := []string{"-f", "-u", "bird", "-g", "bird", "-c", filepath.Join(birdDir, "bird.conf"), "-s", filepath.Join(birdDir, "bird.ctl"), "-P", pid}
	// It removes this file when it ends in order. Otherwise its routes are still in
	// the kernel, and have to stay until neighbors with graceful restart are back.
	if _, err := os.Stat(pid); err == nil {
		args = append(args, "-R")
	}
	return args
}

// supervise keeps a program running until ctx ends.
func supervise(ctx context.Context, log *slog.Logger, pause time.Duration, name string, args func() []string) {
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, name, args()...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
		cmd.WaitDelay = 3 * time.Second
		err := cmd.Run()
		if ctx.Err() != nil {
			return
		}
		log.Error("program ended, starting it again", "program", name, "error", err)
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
	}
}

func seed(e *engine.Engine) error {
	b, err := os.ReadFile(startupCopy)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return e.Seed(string(b))
}
