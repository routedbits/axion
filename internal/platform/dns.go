package platform

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

// StartDNS implements System. Whoever calls it only chooses among the servers of this
// router: the program, its user, its rights and the place of its configuration are fixed.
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
	if err := m.stopDNS(name); err != nil {
		return err
	}
	if len(m.runningDNS()) >= dns.MaxServers {
		return fmt.Errorf("there are %d DNS servers already", dns.MaxServers)
	}
	if m.Knot == nil || m.Knot.Uid == 0 || m.Knot.Gid == 0 {
		return errors.New("there is no user for DNS servers")
	}
	cmd := exec.Command("/usr/sbin/knotd", "-c", filepath.Join(m.Servers, name, "knot.conf"))
	cmd.Dir, cmd.Env = "/", []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: m.Knot, AmbientCaps: []uintptr{unix.CAP_NET_BIND_SERVICE}, Setpgid: true}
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

// stopDNS kills it: there is nothing that it would have to save.
func (m *Root) stopDNS(name string) error {
	if k := m.started[name]; k != nil {
		_ = k.process.Kill() // fails if it has ended
		select {
		case <-k.ended:
			delete(m.started, name)
		case <-time.After(knotStopTime):
			return fmt.Errorf("the DNS server %s does not end", name)
		}
	}
	if m.Groups == "" {
		return nil
	}
	// It may be from before this process was started.
	dir := m.knotGroup(name)
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.kill"), []byte("1"), 0o644); err != nil {
		return err
	}
	deadline := time.Now().Add(knotStopTime)
	for {
		err := os.Remove(dir)
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the DNS server %s does not end: %w", name, err)
		}
		time.Sleep(10 * time.Millisecond)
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
