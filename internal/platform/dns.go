package platform

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/dns"
	"github.com/routedbits/axion/internal/vrf"
)

const (
	minKnotMemory = 16   // MiB
	maxKnotMemory = 4096 // MiB
	knotStopTime  = 5 * time.Second
)

// ErrNoBinding is returned for DNS servers in routing instances where a process cannot be
// bound to one.
var ErrNoBinding = errors.New("a container cannot run a DNS server in a routing instance")

// PrepareDNS implements System. It ends a server with this name and makes an empty
// directory for the next one. That belongs to the caller, and nobody else may enter it yet.
// Its group is that of the server, and so is that of everything that is created in it.
func (m *Root) PrepareDNS(name string) error {
	if _, err := dns.ServerName(name); err != nil {
		return err
	}
	m.knots.Lock()
	defer m.knots.Unlock()
	if err := m.stopDNS(name); err != nil {
		return err
	}
	slot, err := m.freeSlot()
	if err != nil {
		return err
	}
	user := m.Knots[slot]
	dir := filepath.Join(m.Servers, name)
	err = errors.Join(
		// The caller lists it, and servers only pass.
		os.MkdirAll(m.Servers, 0o751), os.Chown(m.Servers, 0, int(m.Owner.Gid)), os.Chmod(m.Servers, 0o751), //nolint:gosec // see above
		os.Mkdir(dir, 0o700), os.Chown(dir, int(m.Owner.Uid), int(user.Gid)), os.Chmod(dir, 0o700|fs.ModeSetgid))
	if err != nil {
		return errors.Join(err, m.removeDNS(name))
	}
	if m.slots == nil {
		m.slots = map[string]int{}
	}
	m.slots[name] = slot
	return nil
}

// freeSlot returns a user that no server has.
func (m *Root) freeSlot() (int, error) {
	used := map[int]bool{}
	for _, name := range append(m.runningDNS(), slices.Collect(maps.Keys(m.slots))...) {
		used[m.slotOf(name)] = true
	}
	for i, k := range m.Knots {
		if k.Uid == 0 || k.Gid == 0 {
			return 0, errors.New("DNS servers must not run as root")
		}
		if !used[i] {
			return i, nil
		}
	}
	return 0, fmt.Errorf("there are %d DNS servers already", len(used))
}

// slotOf returns which user a server has, or -1. One from before this process was started
// is known by its processes.
func (m *Root) slotOf(name string) int {
	if i, ok := m.slots[name]; ok {
		return i
	}
	if m.Groups != "" {
		b, _ := os.ReadFile(filepath.Join(m.knotGroup(name), "cgroup.procs"))
		for _, pid := range strings.Fields(string(b)) {
			if uid, ok := owner("/proc/" + pid); ok {
				return slices.IndexFunc(m.Knots, func(k syscall.Credential) bool { return k.Uid == uid })
			}
		}
	}
	return -1
}

func owner(file string) (uint32, bool) {
	i, err := os.Stat(file)
	if err != nil {
		return 0, false
	}
	s, ok := i.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return s.Uid, true
}

// StartDNS implements System. Whoever calls it only chooses among the servers that were
// prepared: the program, its user, its rights and the place of its configuration are fixed.
func (m *Root) StartDNS(name, instance string, memory int) error {
	if _, err := dns.ServerName(name); err != nil {
		return err
	}
	if instance != "" {
		if _, err := vrf.NameType.Parse(instance); err != nil {
			return err
		}
	}
	if memory < minKnotMemory || memory > maxKnotMemory {
		return fmt.Errorf("%d MB is not a limit from %d to %d", memory, minKnotMemory, maxKnotMemory)
	}
	m.knots.Lock()
	defer m.knots.Unlock()
	slot, ok := m.slots[name]
	if !ok || slices.Contains(m.runningDNS(), name) {
		return fmt.Errorf("the DNS server %s is not prepared", name)
	}
	user := m.Knots[slot]
	cmd := exec.Command("/usr/sbin/knotd", "-c", filepath.Join(m.Servers, name, "knot.conf"))
	cmd.Dir, cmd.Env = "/", []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &user, AmbientCaps: []uintptr{unix.CAP_NET_BIND_SERVICE}, Setpgid: true}
	start := cmd.Start
	if m.Groups == "" {
		if instance != "" {
			return ErrNoBinding
		}
	} else {
		start = func() error { return startNameless(cmd) }
		group, err := m.dnsGroup(name, instance, memory)
		if err != nil {
			return err
		}
		defer func() { _ = group.Close() }()
		cmd.SysProcAttr.UseCgroupFD, cmd.SysProcAttr.CgroupFD = true, int(group.Fd())
	}
	if err := start(); err != nil {
		return err
	}
	// Unlike this process, it may be ended when the memory is short.
	_ = os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", cmd.Process.Pid), []byte("0"), 0o644)
	k := &knot{process: cmd.Process, ended: make(chan struct{})}
	if m.started == nil {
		m.started = map[string]*knot{}
	}
	m.started[name] = k
	// essential: it only waits, so that no zombie stays
	go func() {
		_ = cmd.Wait()
		close(k.ended)
	}()
	return nil
}

// startNameless starts a program that does not see the name of this machine. Knot would
// look it up in the DNS before it does anything, and wait if nobody answers.
func startNameless(cmd *exec.Cmd) error {
	started := make(chan error, 1)
	// essential: the thread cannot be used for anything else, so it ends with this
	go func() {
		runtime.LockOSThread()
		if err := unix.Unshare(unix.CLONE_NEWUTS); err != nil {
			started <- err
			return
		}
		if err := unix.Sethostname([]byte("127.0.0.1")); err != nil { // needs no server
			started <- err
			return
		}
		started <- cmd.Start()
	}()
	return <-started
}

// knot is a process that this one has started.
type knot struct {
	process *os.Process
	ended   chan struct{}
}

func (k *knot) running() bool {
	select {
	case <-k.ended:
		return false
	default:
		return true
	}
}

// StopDNS implements System.
func (m *Root) StopDNS(name string) error {
	if _, err := dns.ServerName(name); err != nil {
		return err
	}
	m.knots.Lock()
	defer m.knots.Unlock()
	return m.stopDNS(name)
}

// stopDNS kills it, with everything that it may have started: there is nothing that it
// would have to save. Then it removes its directory, which has keys in it. The daemon could
// not do that if somebody has taken over the server and made directories there.
func (m *Root) stopDNS(name string) error {
	if m.Groups == "" {
		if slot, ok := m.slots[name]; ok {
			if err := killAll(m.Knots[slot]); err != nil {
				return fmt.Errorf("stop the DNS server %s: %w", name, err)
			}
		}
	} else if err := m.killGroup(name); err != nil {
		return err
	}
	if k := m.started[name]; k != nil {
		_ = k.process.Kill() // fails if it has ended
		select {
		case <-k.ended:
			delete(m.started, name)
		case <-time.After(knotStopTime):
			return fmt.Errorf("the DNS server %s does not end", name)
		}
	}
	if err := m.removeDNS(name); err != nil {
		return err
	}
	delete(m.slots, name)
	return nil
}

// removeDNS removes the directory of a server. Only root can write to the one above, so
// nobody can lead it somewhere else.
func (m *Root) removeDNS(name string) error {
	r, err := os.OpenRoot(m.Servers)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	err = errors.Join(r.RemoveAll(name), r.Close())
	_ = os.Remove(m.Servers) // if it was the last one
	return err
}

// killAll kills all processes of a user at once, so that none can start another one
// meanwhile.
func killAll(user syscall.Credential) error {
	for deadline := time.Now().Add(knotStopTime); ; time.Sleep(10 * time.Millisecond) {
		c := exec.Command("/bin/kill", "-9", "-1") // not itself
		c.Env, c.SysProcAttr = []string{}, &syscall.SysProcAttr{Credential: &user}
		_ = c.Run() // fails if there is none
		if c.ProcessState == nil {
			return errors.New("cannot run kill")
		}
		if !hasProcesses(user.Uid) {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("some of its processes do not end")
		}
	}
}

func hasProcesses(uid uint32) bool {
	l, _ := filepath.Glob("/proc/[0-9]*") // the pattern is valid
	return slices.ContainsFunc(l, func(dir string) bool {
		if u, ok := owner(dir); !ok || u != uid {
			return false
		}
		b, err := os.ReadFile(filepath.Join(dir, "stat"))
		_, state, _ := strings.Cut(string(b), ") ")
		return err == nil && !strings.HasPrefix(state, "Z") // that one only waits for its parent
	})
}

// killGroup kills a server with its cgroup, which may be from before this process was
// started.
func (m *Root) killGroup(name string) error {
	dir := m.knotGroup(name)
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.kill"), []byte("1"), 0o644); err != nil {
		return err
	}
	for deadline := time.Now().Add(knotStopTime); ; time.Sleep(10 * time.Millisecond) {
		err := os.Remove(dir)
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the DNS server %s does not end: %w", name, err)
		}
	}
}

// RunningDNS implements System.
func (m *Root) RunningDNS() ([]string, error) {
	m.knots.Lock()
	defer m.knots.Unlock()
	return m.runningDNS(), nil
}

func (m *Root) runningDNS() []string {
	out := []string{}
	if m.Groups == "" {
		for name, k := range m.started {
			if k.running() {
				out = append(out, name)
			}
		}
		return out
	}
	l, _ := filepath.Glob(m.knotGroup("*")) // the pattern is valid
	for _, dir := range l {
		if b, err := os.ReadFile(filepath.Join(dir, "cgroup.procs")); err == nil && len(b) > 0 {
			out = append(out, strings.TrimPrefix(filepath.Base(dir), dns.DevicePrefix))
		}
	}
	return out
}

func (m *Root) knotGroup(name string) string { return filepath.Join(m.Groups, dns.Device(name)) }

// dnsGroup creates the cgroup for a server: with a limit for its memory, and bound to its
// routing instance.
func (m *Root) dnsGroup(name, instance string, memory int) (*os.File, error) {
	dir := m.knotGroup(name)
	if err := os.Mkdir(dir, 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "memory.max"), fmt.Appendf(nil, "%dM", memory), 0o644); err != nil {
		return nil, err
	}
	// Compressed memory is memory, too. The file is missing if there is no swap.
	swap, err := os.OpenFile(filepath.Join(dir, "memory.swap.max"), os.O_WRONLY, 0)
	if err == nil {
		_, err = swap.WriteString("0")
		err = errors.Join(err, swap.Close())
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	f, err := os.Open(dir)
	if err != nil || instance == "" {
		return f, err
	}
	i, err := net.InterfaceByName(vrf.Device(instance))
	if err == nil {
		err = bindGroup(int(f.Fd()), i.Index)
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("routing instance %s: %w", instance, err), f.Close())
	}
	return f, nil
}

// bindGroup makes all sockets of a cgroup belong to an interface from the beginning, as
// "ip vrf exec" does. Knot has no option for that.
func bindGroup(group, index int) error {
	// r1 is a struct bpf_sock, whose first field is bound_dev_if.
	code := []struct {
		op   uint8
		regs uint8 // source in the upper half
		off  int16
		imm  int32
	}{
		{unix.BPF_ALU64 | unix.BPF_MOV | unix.BPF_K, 2, 0, int32(index)},
		{unix.BPF_STX | unix.BPF_MEM | unix.BPF_W, 2<<4 | 1, 0, 0},
		{unix.BPF_ALU64 | unix.BPF_MOV | unix.BPF_K, 0, 0, 1}, // allowed
		{unix.BPF_JMP | unix.BPF_EXIT, 0, 0, 0},
	}
	var program []byte
	for _, c := range code {
		program = append(program, c.op, c.regs)
		program = binary.NativeEndian.AppendUint16(program, uint16(c.off))
		program = binary.NativeEndian.AppendUint32(program, uint32(c.imm))
	}
	license := []byte("GPL\x00")
	load := struct {
		kind, count uint32
		program     unsafe.Pointer
		license     unsafe.Pointer
		_           [96]byte // everything else is zero
	}{kind: unix.BPF_PROG_TYPE_CGROUP_SOCK, count: uint32(len(code)), program: unsafe.Pointer(&program[0]), license: unsafe.Pointer(&license[0])}
	fd, err := bpf(unix.BPF_PROG_LOAD, unsafe.Pointer(&load), unsafe.Sizeof(load))
	if err != nil {
		return fmt.Errorf("load a program that binds sockets: %w", err)
	}
	defer func() { _ = unix.Close(fd) }() // the cgroup keeps it
	attach := struct{ target, program, kind, flags uint32 }{uint32(group), uint32(fd), unix.BPF_CGROUP_INET_SOCK_CREATE, 0}
	if _, err := bpf(unix.BPF_PROG_ATTACH, unsafe.Pointer(&attach), unsafe.Sizeof(attach)); err != nil {
		return fmt.Errorf("bind sockets: %w", err)
	}
	return nil
}

func bpf(command uintptr, attributes unsafe.Pointer, size uintptr) (int, error) {
	r, _, errno := unix.Syscall(unix.SYS_BPF, command, uintptr(attributes), size)
	if errno != 0 {
		return 0, errno
	}
	return int(r), nil
}
