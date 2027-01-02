package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/dns"
	"github.com/routedbits/axion/internal/guest"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/platform"
	"github.com/routedbits/axion/internal/privileged"
)

// Arguments that make this program the daemon, when it starts itself again.
const (
	Unprivileged          = "unprivileged"
	UnprivilegedContainer = "unprivileged-container"
)

const (
	account     = "axion" // what the daemon runs as
	birdAccount = "bird"
	// knotAccount is the first part of the names of users for DNS servers. Each has one of
	// its own, as they must not reach each other. Only what they write belongs to them.
	knotAccount = "knot"
	testAccount = "speedtest" // runs iperf3
	stopTime    = 5 * time.Second

	// If the memory runs out and no limit was reached, the kernel ends what uses the
	// most. This makes it prefer BIRD, which has -900, to the management, which is
	// needed to repair anything. If that leaks, it becomes the largest all the same.
	// Programs that the daemon starts inherit this, but they are small.
	oomScore = "-950"
)

// rights are the capabilities of the daemon. With them it can reconfigure the
// network, but not read or write the files of others, load modules, mount, or
// run anything as root.
var rights = []uintptr{
	unix.CAP_NET_ADMIN,        // interfaces, firewall, VRFs
	unix.CAP_NET_RAW,          // ping, tcpdump, DHCP
	unix.CAP_NET_BIND_SERVICE, // SSH, port 80 for certificates
	unix.CAP_KILL,             // BIRD, if it hangs
	unix.CAP_SYS_TIME,         // NTP
	unix.CAP_SYSLOG,           // messages of the kernel
}

// Root is what init starts. It starts the daemon without its own rights, and
// does for it the little that needs them.
func Root(ctx context.Context) error {
	return root(ctx, slog.New(logs.Handler(logs.NewBuffer(4<<10), os.Stderr)), nil)
}

// root is the same for machines and containers, where stop ends the container.
func root(ctx context.Context, log *slog.Logger, stop func()) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// It waits most of its life, and should not take memory from others.
	debug.SetGCPercent(20)
	container := stop != nil
	id, err := credential(account)
	if err != nil {
		return err
	}
	bird, err := credential(birdAccount)
	if err != nil {
		return err
	}
	knots, err := knotCredentials()
	if err != nil {
		return err
	}
	tester, err := credential(testAccount)
	if err != nil {
		return err
	}
	id.Groups = []uint32{bird.Gid}
	for _, k := range knots {
		id.Groups = append(id.Groups, k.Gid)
	}
	system, err := rootSystem(stop)
	if err != nil {
		return err
	}
	system.Knots, system.Tester, system.Owner, system.Servers = knots, tester, id, dnsDir
	if !container {
		// If this process has ended while the disk was frozen.
		if _, err := system.Thaw(); err != nil {
			log.Warn("the disk may not be writable", "error", err)
		}
	}
	if err := prepare(id, container); err != nil {
		return err
	}
	// From now on no program that this one starts can gain rights.
	if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); errno != 0 {
		return fmt.Errorf("give up new privileges: %w", errno)
	}
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte(oomScore), 0o644) // inherited; not allowed in containers

	l, err := listenRoot(id)
	if err != nil {
		return err
	}
	served := make(chan error, 1)
	// essential: the daemon cannot work without it
	go func() { served <- privileged.Serve(l, system, log) }()
	ended := make(chan error, 1)
	// essential: this is the daemon
	go func() { ended <- unprivileged(ctx, id, container) }()
	select {
	case err = <-served:
		cancel()
		return errors.Join(err, <-ended)
	case err = <-ended:
		return err
	}
}

// slot returns the running slot. In a container the command line is that of
// the host.
func slot(container bool) string {
	if container {
		return ""
	}
	return platform.Cmdline("/proc", "axion.slot")
}

func rootSystem(stop func()) (*platform.Root, error) {
	r := &platform.Root{
		Sys: "/sys", Dev: "/dev", Work: rootDir, Assets: filepath.Join(assetsDir, "boot"), Bundle: liveBundle, Config: configDir, Stop: stop,
	}
	if platform.Cmdline("/proc", "axion.recovery") != "" {
		r.RecoveryBaud = platform.BootBaud("/proc")
	}
	r.SlotSet = &image.Slots{Running: slot(stop != nil), Open: r.OpenSlot, Env: platform.Env{Machine: r}}
	if stop != nil {
		return r, nil // containers have no system images to check
	}
	r.Groups = groupsDir
	var err error
	r.SlotSet.Keys, err = image.ReadKeys(filepath.Join(assetsDir, "release.pub"))
	return r, err
}

func knotCredentials() ([]syscall.Credential, error) {
	var out []syscall.Credential
	for i := range dns.MaxServers {
		c, err := credential(knotAccount + strconv.Itoa(i+1))
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, nil
}

func credential(name string) (*syscall.Credential, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, err
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, errors.Join(err1, err2)
}

// prepare gives the daemon the files that it works with.
func prepare(id *syscall.Credential, container bool) error {
	uid, gid := int(id.Uid), int(id.Gid)
	var errs []error
	for dir, mode := range map[string]fs.FileMode{
		runDir:                   0o711, // others only reach the socket for messages
		filepath.Dir(resolvConf): 0o755,
		configDir:                0o700,
	} {
		errs = append(errs, os.MkdirAll(dir, mode), os.Chown(dir, uid, gid), os.Chmod(dir, mode))
	}
	// Systems before this separation have files of root here.
	errs = append(errs, giveAway(configDir, uid, gid, func(name string) bool {
		return container && name == filepath.Base(startupConf) // of the host
	}))
	if container {
		errs = append(errs, copyStartup(uid, gid))
	} else {
		devices := append([]string{"/dev/kmsg", "/dev/watchdog", "/dev/rtc0"}, guest.Buttons("/sys", "/dev")...)
		if c := guest.Channel("/sys", "/dev"); c != "" {
			devices = append(devices, c)
		}
		for _, dev := range devices {
			if err := os.Chown(dev, uid, gid); !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	// Where all programs send their messages.
	if err := os.Remove("/dev/log"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		errs = append(errs, err)
	}
	return errors.Join(append(errs, os.Symlink(syslogFile, "/dev/log"))...)
}

// giveAway changes the owner of all files in a directory. Its new owner may
// already be at work there, so links must not lead root out of it.
func giveAway(dir string, uid, gid int, except func(name string) bool) error {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	return fs.WalkDir(r.FS(), ".", func(name string, _ fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // removed meanwhile
		}
		if err != nil || except(name) {
			return err
		}
		return r.Lchown(name, uid, gid)
	})
}

func copyStartup(uid, gid int) error {
	b, err := os.ReadFile(startupConf)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	r, err := os.OpenRoot(runDir)
	if err != nil {
		return err
	}
	name := filepath.Base(startupCopy)
	return errors.Join(r.WriteFile(name, b, 0o600), r.Lchown(name, uid, gid), r.Close())
}

// unprivileged runs the daemon until it ends or ctx does.
func unprivileged(ctx context.Context, id *syscall.Credential, container bool) error {
	// The kernel ends the daemon together with this thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	self, err := os.Executable()
	if err != nil {
		return err
	}
	granted, err := allowed(rights)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, self, map[bool]string{false: Unprivileged, true: UnprivilegedContainer}[container])
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = stopTime
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: id, AmbientCaps: granted, Pdeathsig: syscall.SIGTERM}
	err = cmd.Run()
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// allowed returns the rights that this process has: a container may lack some.
func allowed(want []uintptr) ([]uintptr, error) {
	h := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var d [2]unix.CapUserData
	if err := unix.Capget(&h, &d[0]); err != nil {
		return nil, err
	}
	var out []uintptr
	for _, c := range want {
		if d[c/32].Permitted&(1<<(c%32)) != 0 {
			out = append(out, c)
		}
	}
	return out, nil
}

// DropRoot makes a command line that root has started run like the daemon,
// whose socket is the only thing it needs.
func DropRoot() error {
	if os.Geteuid() != 0 {
		return nil
	}
	id, err := credential(account)
	if err != nil {
		return nil // not a router
	}
	if err := errors.Join(syscall.Setgroups(nil), syscall.Setgid(int(id.Gid)), syscall.Setuid(int(id.Uid))); err != nil {
		return fmt.Errorf("cannot give up root: %w", err)
	}
	return nil
}

func listenRoot(id *syscall.Credential) (net.Listener, error) {
	// Nobody can connect until the socket has its owner.
	if err := os.Chmod(rootDir, 0o700); err != nil { //nolint:gosec // a directory
		return nil, err
	}
	if err := os.Remove(rootSocket); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	l, err := net.Listen("unix", rootSocket)
	if err != nil {
		return nil, err
	}
	return l, errors.Join(os.Chmod(rootSocket, 0o600), os.Chown(rootSocket, int(id.Uid), int(id.Gid)), os.Chmod(rootDir, 0o711)) //nolint:gosec // the daemon must get to the socket
}
