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

	"github.com/jvoss/axion/internal/engine"
)

const (
	// startupConf is the first configuration of a container.
	startupConf = configDir + "/startup.conf"
	// networkSysctls holds the settings that belong to the network namespace.
	// All others belong to the host and must not be touched.
	networkSysctls = "/etc/sysctl.d/network.conf"

	minimalBirdConf = "log syslog all;\nrouter id 0.0.0.1;\nprotocol device { }\n"
)

// Container runs the whole router as the first process of a container: what
// init does on a machine, and the daemon.
func Container(ctx context.Context, version string, newLogger func() *slog.Logger) error {
	ctx, stop := context.WithCancel(ctx)
	var services sync.WaitGroup
	defer services.Wait()
	defer stop()

	log := slog.Default()
	start := func(name string, args ...string) {
		services.Go(func() { supervise(ctx, log, time.Second, name, args...) })
	}
	start("syslogd", "-n", "-C128")
	for range 50 { // until there is a log to write to
		if _, err := os.Stat("/dev/log"); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	log = newLogger()

	if out, err := exec.CommandContext(ctx, "sysctl", "-q", "-p", networkSysctls).CombinedOutput(); err != nil {
		log.Warn("cannot change all network settings, the container needs more privileges to forward packets", "output", string(out))
	}
	if err := prepareBird(); err != nil {
		return err
	}
	for _, dir := range []string{runDir, filepath.Dir(resolvConf)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	start("bird", "-f", "-u", "bird", "-g", "bird", "-c", filepath.Join(birdDir, "bird.conf"),
		"-s", filepath.Join(birdDir, "bird.ctl"), "-P", filepath.Join(birdDir, "bird.pid"))
	return run(ctx, version, log, stop)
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
	return errors.Join(
		os.MkdirAll(birdDir, 0o770),
		os.Chown(birdDir, 0, gid),
		os.Chmod(birdDir, 0o770|fs.ModeSetgid),
		os.WriteFile(filepath.Join(birdDir, "bird.conf"), []byte(minimalBirdConf), 0o640),
	)
}

// supervise keeps a program running until ctx ends.
func supervise(ctx context.Context, log *slog.Logger, pause time.Duration, name string, args ...string) {
	for ctx.Err() == nil {
		cmd := exec.CommandContext(ctx, name, args...)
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
	b, err := os.ReadFile(startupConf)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return e.Seed(string(b))
}
