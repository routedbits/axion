// Package platform implements api.Platform for the running machine.
package platform

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/routedbits/axion/internal/packages"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/hardware"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/nat64"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/speedtest"
)

// Machine is the running system, as far as it takes no special rights. The
// paths are variable for tests.
type Machine struct {
	// System does what needs root.
	System
	Version   string
	Slot      string       // that is running, or ""
	Container bool         // its images and the disks belong to the host
	Proc      string       // /proc
	Sys       string       // /sys
	Assets    string       // see Root
	Log       *slog.Logger // optional
	Trial     string       // file with the reason if a new version was not kept
	// Leaving, if set, is called when the machine is about to go down.
	Leaving func()

	dial func(ctx context.Context, network, address string) (net.Conn, error) // in tests

	mu     sync.Mutex
	sample cpuSample
	name   string // that is configured, or ""
	domain string // the same

	serialMu  sync.Mutex
	serial    *int   // the speed that was asked for last
	serialErr string // what was logged about it
}

// System is what only root can do. Whoever may ask for it can neither run
// programs nor write files of their choice: images are only accepted with
// their signature.
type System interface {
	Slots() ([]image.Slot, error)
	Upgrade(r io.Reader, o api.UpgradeOptions) (*image.Manifest, error)
	BootSlot(slot string) (*image.Manifest, error)
	RollbackSoftware() (*image.Manifest, error)
	Confirmed() (bool, error)
	Confirm() error
	Install(ctx context.Context, disk string) (*image.Manifest, error)
	Reboot() error
	PowerOff() error
	SetHostname(name string) error
	// SetSerialSpeed sets the speed of the serial console in baud, now and for the next
	// starts. Zero is the default.
	SetSerialSpeed(baud int) error
	// Freeze stops writing to the disk until Thaw, or for guest.FreezeLimit.
	// They return the number of file systems.
	Freeze() (int, error)
	Thaw() (int, error)
	// PrepareDNS makes an empty directory for a DNS server that is to be started, and ends
	// one with the same name.
	PrepareDNS(name string) error
	// StartDNS starts a DNS server that was prepared, with a limit for its memory in MiB.
	StartDNS(name, instance string, memory int) error
	// StopDNS also removes the directory of the server.
	StopDNS(name string) error
	RunningDNS() ([]string, error)
	// RunSpeedTest writes what iperf3 says about a test, until it is over or ctx ends.
	RunSpeedTest(ctx context.Context, o speedtest.Options, w io.Writer) error
	// RunSpeedServer does the same for the server against which others measure.
	RunSpeedServer(ctx context.Context, o speedtest.ServerOptions, w io.Writer) error
	// AwaitSpeedServer returns when a server that was cancelled has ended.
	AwaitSpeedServer() error
	// Translation between the two interfaces of NAT64, and nowhere else.
	nat64.System
	// Serials returns the serial numbers of the machine.
	Serials() (hardware.Serials, error)
}

// Root implements System. It must run as root.
type Root struct {
	Sys     string // /sys
	Dev     string // /dev
	Assets  string // boot loader images
	Bundle  string // the system image on the ISO, when booted from it
	Config  string // configuration partition
	Work    string // for temporary mounts; nobody else may write there
	SlotSet *image.Slots
	// RecoveryBaud is the speed of the serial console in recovery mode, which has no
	// configuration.
	RecoveryBaud int
	// Knots are the users of DNS servers, one for each that can run at the same time.
	Knots   []syscall.Credential
	Owner   *syscall.Credential // who writes the files for DNS servers
	Servers string              // directory with one of each DNS server, in one where only root can write
	Groups  string              // where cgroups are mounted, "" in a container
	Tester  *syscall.Credential // who runs speed tests, and nothing else
	// Stop, if set, means that the system is a container. It ends it.
	Stop func()

	knots   sync.Mutex
	started map[string]*knot
	slots   map[string]int // which of Knots a DNS server has

	programs nat64.Programs

	testing    sync.Mutex // during a speed test
	serving    sync.Mutex // while the server for them runs
	mounting   sync.Mutex // Work has one place for it
	freezing   sync.Mutex
	thaw       *time.Timer                         // while frozen
	freezeFunc func(dir string, frozen bool) error // in tests
}

// DefaultHostname is used when none is configured.
const DefaultHostname = "axion"

// ErrContainer is returned for what only a machine can do.
var ErrContainer = errors.New("not possible in a container")

// Cmdline returns the value of a kernel command line parameter.
func Cmdline(proc, name string) string {
	b, _ := os.ReadFile(filepath.Join(proc, "cmdline")) // always there
	for _, f := range strings.Fields(string(b)) {
		if k, v, _ := strings.Cut(f, "="); k == name {
			return v
		}
	}
	return ""
}

// SetHostname names the router. A container without a name of its own keeps the
// one that it was given.
func (m *Machine) SetHostname(name string) error {
	m.mu.Lock()
	m.name = name
	m.mu.Unlock()
	if name == "" && m.Container {
		return nil
	}
	return m.System.SetHostname(cmp.Or(name, DefaultHostname))
}

// SetDomain sets the domain of the router, "" for none.
func (m *Machine) SetDomain(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.domain = name
}

// hostname prefers the configured name, as the runtime of a container may not
// let us tell it to the kernel.
func (m *Machine) hostname() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.name != "" {
		return m.name, nil
	}
	return os.Hostname()
}

// Info implements api.Platform.
func (m *Machine) Info() (api.Info, error) {
	host, err := m.hostname()
	kernel, err2 := os.ReadFile(filepath.Join(m.Proc, "sys/kernel/osrelease"))
	uptime, err3 := os.ReadFile(filepath.Join(m.Proc, "uptime"))
	mem, err4 := m.memory()
	load, _ := os.ReadFile(filepath.Join(m.Proc, "loadavg"))
	number := func(name string) int64 {
		b, _ := os.ReadFile(filepath.Join(m.Proc, "sys/net/netfilter", name)) // missing without connection tracking
		n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		return n
	}
	var load1 float64
	_, _ = fmt.Sscan(string(load), &load1) // zero if unknown
	seconds, _, _ := strings.Cut(string(uptime), ".")
	up, _ := strconv.ParseInt(seconds, 10, 64)
	m.mu.Lock()
	domain := m.domain
	m.mu.Unlock()
	var machine hardware.Identity
	if !m.Container {
		machine = hardware.Identify(m.Sys)
	}
	return api.Info{
		Machine: machine, Hostname: host, Domain: domain, Version: m.Version, Kernel: strings.TrimSpace(string(kernel)), Slot: m.Slot,
		Container: m.Container, Uptime: up, MemoryTotal: mem["MemTotal:"], MemoryFree: mem["MemAvailable:"],
		SwapTotal: mem["SwapTotal:"], SwapFree: mem["SwapFree:"], CPUs: runtime.NumCPU(), CPUPercent: m.cpu(), Load: load1,
		Connections: number("nf_conntrack_count"), ConnectionsMax: number("nf_conntrack_max"),
		Failed: m.gaveUp(),
	}, errors.Join(err, err2, err3, err4)
}

// Hardware implements api.Platform.
func (m *Machine) Hardware(serials bool) (hardware.Hardware, error) {
	mem, err := m.memory()
	if m.Container {
		h := hardware.Hardware{Container: true, Memory: mem["MemTotal:"], Cards: []hardware.Card{}}
		h.Processor, h.Virtual = hardware.Processors(m.Proc)
		return h, err
	}
	h := hardware.Read(m.Sys, m.Proc)
	h.Memory = mem["MemTotal:"]
	if serials {
		if s, err := m.Serials(); err == nil {
			h.Add(s)
		} else if m.Log != nil {
			m.Log.Warn("cannot read the serial numbers of the machine", "error", err)
		}
	}
	return h, err
}

// Serials implements System.
func (m *Root) Serials() (hardware.Serials, error) {
	if m.Stop != nil {
		return hardware.Serials{}, ErrContainer
	}
	return hardware.ReadSerials(m.Sys), nil
}

func (m *Machine) memory() (map[string]int64, error) {
	b, err := os.ReadFile(filepath.Join(m.Proc, "meminfo"))
	out := map[string]int64{}
	for l := range strings.Lines(string(b)) {
		var name string
		var kib int64
		_, _ = fmt.Sscan(l, &name, &kib) // other lines do not matter
		out[name] = kib << 10
	}
	return out, err
}

// cpuWindow is the shortest time to measure the CPU usage over.
const cpuWindow = time.Second

type cpuSample struct {
	at          time.Time
	busy, total float64
	percent     float64
}

// cpu returns the usage since an earlier call.
func (m *Machine) cpu() float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if time.Since(m.sample.at) < cpuWindow {
		return m.sample.percent
	}
	b, _ := os.ReadFile(filepath.Join(m.Proc, "stat")) // always there
	first, _, _ := strings.Cut(string(b), "\n")
	now := cpuSample{at: time.Now()}
	for i, f := range strings.Fields(strings.TrimPrefix(first, "cpu")) {
		v, _ := strconv.ParseFloat(f, 64)
		if i > 7 {
			break // guests, which are part of the others
		}
		now.total += v
		if i != 3 && i != 4 { // idle, waiting for disks
			now.busy += v
		}
	}
	if d := now.total - m.sample.total; d > 0 && m.sample.total > 0 {
		now.percent = 100 * (now.busy - m.sample.busy) / d
	}
	m.sample = now
	return now.percent
}

// Reboot restarts the machine after a moment.
func (m *Machine) Reboot() error { return m.leave(m.System.Reboot) }

// PowerOff turns the machine off after a moment.
func (m *Machine) PowerOff() error { return m.leave(m.System.PowerOff) }

func (m *Machine) leave(how func() error) error {
	err := how()
	if err == nil && m.Leaving != nil {
		m.Leaving()
	}
	return err
}

// later runs a command after the client got its answer.
func later(name string) error {
	path, err := exec.LookPath(name)
	if err != nil {
		return err
	}
	time.AfterFunc(time.Second, func() { _ = exec.Command(path).Run() })
	return nil
}

// Reboot implements System.
func (m *Root) Reboot() error { return m.leave("reboot") }

// PowerOff implements System.
func (m *Root) PowerOff() error { return m.leave("poweroff") }

func (m *Root) leave(command string) error {
	if m.Stop != nil {
		time.AfterFunc(time.Second, m.Stop)
		return nil
	}
	_, _ = m.Thaw() // or the end would wait for it
	return later(command)
}

// Besides the disk itself, eMMC has small areas for boot loaders.
var notDisks = regexp.MustCompile(`^(loop|ram|zram|sr|fd|dm-|md|nbd|mmcblk\d+(boot|gp|rpmb))`)

func readBlock(sys string, parts ...string) string {
	b, _ := os.ReadFile(filepath.Join(append([]string{sys, "block"}, parts...)...)) // not all disks have all files
	return strings.TrimSpace(string(b))
}

// Disks implements api.Platform.
func (m *Machine) Disks() ([]api.Disk, error) {
	if m.Container {
		return []api.Disk{}, nil
	}
	return disks(m.Sys)
}

func disks(sys string) ([]api.Disk, error) {
	entries, err := os.ReadDir(filepath.Join(sys, "block"))
	if err != nil {
		return nil, err
	}
	out := []api.Disk{}
	for _, e := range entries {
		sectors, _ := strconv.ParseInt(readBlock(sys, e.Name(), "size"), 10, 64)
		if notDisks.MatchString(e.Name()) || sectors == 0 || readBlock(sys, e.Name(), "ro") == "1" {
			continue
		}
		out = append(out, api.Disk{Name: e.Name(), Size: sectors * 512, Model: cmp.Or(readBlock(sys, e.Name(), "device/model"), readBlock(sys, e.Name(), "device/name"))})
	}
	return out, nil
}

// partition finds a partition of a disk by its label.
func (m *Root) partition(disk, label string) (string, error) {
	files, _ := filepath.Glob(filepath.Join(m.Sys, "block", disk, disk+"*", "uevent")) // the pattern is valid
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err == nil && strings.Contains("\n"+string(b), "\nPARTNAME="+label+"\n") {
			return filepath.Join(m.Dev, filepath.Base(filepath.Dir(f))), nil
		}
	}
	return "", fmt.Errorf("disk %s has no partition %s", disk, label)
}

// SystemDisk returns the disk that holds the running slot.
func (m *Root) SystemDisk() (string, error) {
	root, err := os.ReadFile(filepath.Join(m.Work, "root-device")) // written by the initramfs
	if err != nil {
		return "", err
	}
	files, _ := filepath.Glob(filepath.Join(m.Sys, "block", "*", strings.TrimSpace(string(root)), "uevent"))
	if len(files) != 1 {
		return "", errors.New("cannot tell which disk the system runs from")
	}
	return filepath.Base(filepath.Dir(filepath.Dir(files[0]))), nil
}

// Slots implements System.
func (m *Root) Slots() ([]image.Slot, error) { return m.SlotSet.List() }

// Upgrade implements System.
func (m *Root) Upgrade(r io.Reader, o api.UpgradeOptions) (*image.Manifest, error) {
	want, err := outbound.Checksum(o.SHA256)
	if err != nil {
		return nil, err
	}
	return m.SlotSet.Upgrade(&verified{r, sha256.New(), want}, o.Stage)
}

// RollbackSoftware implements System.
func (m *Root) RollbackSoftware() (*image.Manifest, error) { return m.SlotSet.Rollback() }

// BootSlot implements System.
func (m *Root) BootSlot(slot string) (*image.Manifest, error) { return m.SlotSet.Boot(slot) }

// Confirmed implements System.
func (m *Root) Confirmed() (bool, error) { return m.SlotSet.Confirmed() }

// Confirm implements System.
func (m *Root) Confirm() error { return m.SlotSet.Confirm() }

// SetHostname implements System.
func (m *Root) SetHostname(name string) error {
	err := unix.Sethostname([]byte(name))
	if m.Stop != nil && errors.Is(err, unix.EPERM) {
		return nil // decided by the runtime
	}
	return err
}

// OpenSlot opens a partition of the system disk.
func (m *Root) OpenSlot(label string, write bool) (image.Partition, error) {
	disk, err := m.SystemDisk()
	if err != nil {
		return nil, err
	}
	dev, err := m.partition(disk, label)
	if err != nil {
		return nil, err
	}
	mode := os.O_RDONLY
	if write {
		mode = os.O_RDWR
	}
	f, err := os.OpenFile(dev, mode, 0)
	return device{f}, err
}

type device struct{ *os.File }

func (d device) Size() (int64, error) { return d.Seek(0, io.SeekEnd) }

// Sync also drops the page cache, so that verification reads the medium.
func (d device) Sync() error {
	return errors.Join(d.File.Sync(), unix.Fadvise(int(d.Fd()), 0, 0, unix.FADV_DONTNEED))
}

// mounted runs f with a file system mounted.
func (m *Root) mounted(dev, fstype string, f func(dir string) error) error {
	m.mounting.Lock()
	defer m.mounting.Unlock()
	dir := filepath.Join(m.Work, "mnt")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := unix.Mount(dev, dir, fstype, unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("mount %s: %w", dev, err)
	}
	return errors.Join(f(dir), unix.Unmount(dir, 0))
}

// Env gives access to the GRUB environment on the EFI system partition.
type Env struct{ Machine *Root }

func (e Env) with(f func(file string) error) error {
	disk, err := e.Machine.SystemDisk()
	if err != nil {
		return err
	}
	dev, err := e.Machine.partition(disk, image.LabelESP)
	if err != nil {
		return err
	}
	return e.Machine.mounted(dev, "vfat", func(dir string) error { return f(filepath.Join(dir, "grub/grubenv")) })
}

// Load implements image.EnvStore.
func (e Env) Load() (env image.Env, err error) {
	err = e.with(func(file string) error {
		b, err := os.ReadFile(file)
		if err == nil {
			env, err = image.ParseEnv(b)
		}
		return err
	})
	return env, err
}

// Save implements image.EnvStore. The file is overwritten in place, which is
// what GRUB does as well.
func (e Env) Save(env image.Env) error {
	b, err := env.Bytes()
	if err != nil {
		return err
	}
	return e.with(func(file string) error {
		f, err := os.OpenFile(file, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		_, err = f.Write(b)
		return errors.Join(err, f.Sync(), f.Close())
	})
}

// Install implements System.
func (m *Root) Install(_ context.Context, disk string) (*image.Manifest, error) {
	if m.Stop != nil {
		return nil, ErrContainer
	}
	if m.SlotSet.Running != "" {
		return nil, errors.New("the system is already installed; boot the ISO to install it to another disk")
	}
	all, err := disks(m.Sys)
	if err != nil {
		return nil, err
	}
	var size int64
	for _, d := range all {
		if d.Name == disk {
			size = d.Size
		}
	}
	if size == 0 {
		return nil, fmt.Errorf("there is no disk %q", disk)
	}
	bundle, err := os.Open(m.Bundle)
	if err != nil {
		return nil, err
	}
	defer func() { _ = bundle.Close() }()
	// O_EXCL fails if something on the disk is mounted.
	d, err := os.OpenFile(filepath.Join(m.Dev, disk), os.O_RDWR|unix.O_EXCL, 0)
	if err != nil {
		return nil, err
	}
	man, err := image.Install(d, size, os.DirFS(m.Assets), bundle, m.SlotSet.Keys, rand.Reader)
	if err == nil {
		err = d.Sync()
	}
	if err == nil {
		err = unix.IoctlSetInt(int(d.Fd()), unix.BLKRRPART, 0)
	}
	if err := errors.Join(err, d.Close()); err != nil {
		return nil, err
	}
	return man, m.copyConfig(disk)
}

// copyConfig takes the configuration, the TLS key and the interface names along to the installed system.
func (m *Root) copyConfig(disk string) error {
	var dev string
	var err error
	for range 50 { // the kernel announces new partitions asynchronously
		if dev, err = m.partition(disk, image.LabelConfig); err == nil {
			if _, err = os.Stat(dev); err == nil {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		return err
	}
	return m.mounted(dev, "ext4", func(dir string) error {
		err := copyPrivate(m.Config, dir)
		unix.Sync()
		return err
	})
}

// copyPrivate copies a directory with keys and passwords. Others can write to
// it, so nothing that it links to outside is followed.
func copyPrivate(from, to string) error {
	r, err := os.OpenRoot(from)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	return fs.WalkDir(r.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target := filepath.Join(to, name)
		switch {
		case d.IsDir():
			return os.MkdirAll(target, 0o700)
		case !d.Type().IsRegular():
			return nil
		}
		b, err := r.ReadFile(name)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o600)
	})
}

// Packages implements api.Platform.
func (m *Machine) Packages() ([]packages.Component, error) {
	return packages.ReadBOM(filepath.Join(filepath.Dir(m.Assets), "sbom.json"))
}
