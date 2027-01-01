package dns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	confFile = "knot.conf"
	// stateDir is the only directory that Knot may write to. The daemon runs programs with
	// what is in the others, so a weakness in Knot must not lead there.
	stateDir   = "state"
	knotSocket = stateDir + "/knot" // for commands
	// signatures live long enough to survive holidays with a broken clock or server.
	signatureDays = 14
	renewDays     = 7
	// long ago, so that all keys are in use from the beginning. Keys without a time
	// would be in use as well, but all routers should do the same.
	longAgo  = 1577836800
	farAhead = 4102444800
	// maxConnections over TCP. Each costs memory.
	maxConnections = 100
	// idleTime is how many seconds one may do nothing. Resolvers ask at once.
	idleTime = 5
	// rateTable is how many counters the limit for answers has. The default takes 7 MB more,
	// which is twice what the rest needs.
	rateTable = 1 << 16
)

// render returns the configuration of Knot for the zones that have contents. Names and
// numbers are checked by their types, so that they cannot contain syntax.
func render(dir string, s Server) (string, error) {
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	var listen []string
	for _, a := range append(append(s.Addresses[:0:0], s.Addresses...), s.Service...) {
		listen = append(listen, fmt.Sprintf("%q", a.String()+"@53"))
	}
	line("server:\n  rundir: %q\n  listen: [ %s ]", filepath.Join(dir, stateDir), strings.Join(listen, ", "))
	line("  udp-workers: 1\n  tcp-workers: 1\n  background-workers: 1\n  tcp-max-clients: %d\n  tcp-idle-timeout: %d", maxConnections, idleTime)
	// Nobody needs to know which software this is, and on which router.
	line("  identity: \"\"\n  version: \"\"\n  nsid: \"\"")
	// Signing may take long, and who asks has a limit of its own.
	line("control:\n  listen: %q\n  timeout: %d", filepath.Join(dir, knotSocket), 24*60*60)
	line("database:\n  storage: %q\n  journal-db-max-size: 16M\n  kasp-db-max-size: 16M\n  timer-db-max-size: 4M", filepath.Join(dir, stateDir))
	// A warning of the server itself would be that service addresses do not exist yet, and
	// the daemon reports what goes wrong with its own commands.
	line("log:\n- target: syslog\n  server: error\n  control: critical\n  zone: warning")
	line("mod-rrl:\n- id: default\n  rate-limit: %d\n  table-size: %d", s.ResponseRate, rateTable)
	signed := false
	for _, z := range s.Zones {
		signed = signed || len(z.Keys) > 0
	}
	if signed {
		line("policy:")
		for _, nsec3 := range []string{"off", "on"} {
			line("- id: nsec3-%s\n  manual: on\n  rrsig-lifetime: %dd\n  rrsig-refresh: %dd\n  cds-cdnskey-publish: none\n  nsec3: %s\n  nsec3-iterations: 0\n  nsec3-salt-length: 0",
				nsec3, signatureDays, renewDays, nsec3)
		}
	}
	line("template:\n- id: default\n  storage: %q\n  semantic-checks: on\n  zonefile-sync: -1\n  zonefile-load: whole\n  journal-content: none\n  global-module: mod-rrl/default", dir)
	line("zone:")
	for _, z := range s.Zones {
		line("- domain: %q\n  file: %q", z.Name+".", zoneFile(z.Name))
		if len(z.Keys) == 0 {
			continue
		}
		line("  dnssec-signing: on\n  dnssec-policy: nsec3-%s\n  serial-policy: unixtime", map[bool]string{false: "off", true: "on"}[z.NSEC3])
		for _, k := range z.Keys {
			r, err := k.record()
			if err != nil {
				return "", fmt.Errorf("zone %s key %s: %w", z.Name, k.Name, err)
			}
			// Not for Knot, but so that the text changes with the keys.
			line("  # key %s %t", sum(r), k.PublishOnly)
		}
	}
	return b.String(), nil
}

func zoneFile(zone string) string { return fileName(zone) + ".zone" }

// maxOutput of a program that is worth reading.
const maxOutput = 64 << 10

// output is CombinedOutput with a limit: what strangers could make a program say must not
// fill our memory.
func output(c *exec.Cmd) ([]byte, error) {
	var b limited
	c.Stdout, c.Stderr = &b, &b
	err := c.Run()
	return b.Bytes(), err
}

type limited struct{ bytes.Buffer }

func (l *limited) Write(p []byte) (int, error) {
	_, _ = l.Buffer.Write(p[:min(len(p), maxOutput-l.Len())])
	return len(p), nil
}

// prepare writes everything that a server needs into the empty directory that root has made
// for it. New files there belong to the group of the server, which may read them, and write
// to its databases.
func prepare(ctx context.Context, dir, conf string, s Server, text func(zone string) ([]byte, error)) error {
	if err := errors.Join(os.Mkdir(filepath.Join(dir, stateDir), 0o700), os.WriteFile(filepath.Join(dir, confFile), []byte(conf), 0o600)); err != nil {
		return err
	}
	for _, z := range s.Zones {
		b, err := text(z.Name)
		if err != nil {
			return fmt.Errorf("zone %s: %w", z.Name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, zoneFile(z.Name)), b, 0o600); err != nil {
			return err
		}
		for _, k := range z.Keys {
			if err := importKey(ctx, dir, z.Name, k); err != nil {
				return fmt.Errorf("zone %s key %s: %w", z.Name, k.Name, err)
			}
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || name == "." {
			return err
		}
		mode := fs.FileMode(0o640)
		switch {
		case d.IsDir():
			mode = 0o750 | fs.ModeSetgid
		case !d.Type().IsRegular():
			return fmt.Errorf("%s is not a file", name) // nobody has made one
		}
		if name == stateDir || strings.HasPrefix(name, stateDir+"/") {
			mode |= 0o020
		}
		return root.Chmod(name, mode)
	})
	if err != nil {
		return err
	}
	// Only now somebody else may enter.
	return root.Chmod(".", 0o750|fs.ModeSetgid)
}

func importKey(ctx context.Context, dir, zone string, k Key) error {
	b, err := k.pem()
	if err != nil {
		return err
	}
	file := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(file, b, 0o600); err != nil {
		return err
	}
	defer func() { _ = os.Remove(file) }()
	yes := map[bool]string{false: "no", true: "yes"}
	args := []string{
		"-c", filepath.Join(dir, confFile), zone + ".", "import-pem", file, fmt.Sprintf("algorithm=%d", algorithms[k.Algorithm]),
		"ksk=" + yes[k.Role != ZSK], "zsk=" + yes[k.Role != KSK], fmt.Sprintf("created=%d", longAgo), fmt.Sprintf("publish=%d", longAgo),
	}
	if k.PublishOnly {
		args = append(args, fmt.Sprintf("active=%d", farAhead))
	} else {
		args = append(args, fmt.Sprintf("ready=%d", longAgo), fmt.Sprintf("active=%d", longAgo))
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if out, err := output(exec.CommandContext(ctx, "keymgr", args...)); err != nil {
		return fmt.Errorf("keymgr: %w: %s", err, clean(string(out)))
	}
	return nil
}

// write replaces the file of a zone.
func write(dir, zone string, text []byte) error {
	file := filepath.Join(dir, zoneFile(zone))
	next := file + ".new"
	err := errors.Join(os.WriteFile(next, text, 0o600), os.Chmod(next, 0o640)) //nolint:gosec // Knot reads it
	if err != nil {
		return err
	}
	return os.Rename(next, file)
}
