package platform

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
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
	killTime      = 200 * time.Millisecond
	// Knot has less than ten threads, and each of them counts.
	maxKnotProcesses = 128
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
	if m.Groups == "" {
		if err := ownProcesses("/proc"); err != nil {
			return err
		}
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
			if uid, ok := userOf(pid); ok {
				return slices.IndexFunc(m.Knots, func(k syscall.Credential) bool { return k.Uid == uid })
			}
		}
	}
	return -1
}

// userOf returns the user of a process. The owner of its directory in /proc is not
// necessarily that: a process can have it belong to root.
func userOf(pid string) (uid uint32, ok bool) {
	b, _ := os.ReadFile(filepath.Join("/proc", pid, "status")) // it may have ended
	for l := range strings.Lines(string(b)) {
		if v, found := strings.CutPrefix(l, "Uid:"); found {
			_, err := fmt.Sscan(v, &uid)
			return uid, err == nil
		}
	}
	return 0, false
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
	// The shell sets the limit, as a container does not let root do so for other users. Each
	// server has a user of its own, so that none can use up the processes of all others.
	cmd := exec.Command("/bin/sh", "-c", `ulimit -u "$1" && exec /usr/sbin/knotd -c "$2"`, "sh", strconv.Itoa(maxKnotProcesses), filepath.Join(m.Servers, name, "knot.conf"))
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

// removeDNS removes the directory of a server. It first gets another name in a place that
// only root can enter, so whatever is in it is not in the way of the next server.
func (m *Root) removeDNS(name string) error {
	old := m.Servers + ".old"
	if err := os.Mkdir(old, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // and neither is the directory of the servers
		}
		return err
	}
	if err := os.Rename(filepath.Join(m.Servers, name), filepath.Join(old, rand.Text())); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	_ = os.Remove(m.Servers) // if it was the last one
	if err := empty(old); err != nil {
		// The next one tries it again. Only if there is more and more, it has to stop.
		if l, _ := os.ReadDir(old); len(l) > maxLeftovers {
			return fmt.Errorf("cannot remove what earlier DNS servers have left: %w", err)
		}
		return nil
	}
	return os.Remove(old)
}

const maxLeftovers = 100

// empty removes everything in a directory. Directories in directories first move to the
// top, so that it needs no more open files for a deep one.
func empty(dir string) error {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	for {
		l, err := list(r, ".")
		if err != nil || len(l) == 0 {
			return err
		}
		done := 0
		var errs []error
		for _, e := range l {
			if e.IsDir() {
				inside, err := list(r, e.Name())
				errs = append(errs, err)
				for _, x := range inside {
					name := e.Name() + "/" + x.Name()
					if x.IsDir() {
						err = r.Rename(name, rand.Text())
					} else {
						err = r.Remove(name)
					}
					if errs = append(errs, err); err == nil {
						done++
					}
				}
				if len(inside) == maxListed {
					continue // there may be more
				}
			}
			err := r.Remove(e.Name())
			if errs = append(errs, err); err == nil {
				done++
			}
		}
		if done == 0 {
			return errors.Join(errs...)
		}
	}
}

const maxListed = 1000 // files at once, so that many of them need little memory

func list(r *os.Root, dir string) ([]fs.DirEntry, error) {
	f, err := r.Open(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	l, err := f.ReadDir(maxListed)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return l, err
}

// ownProcesses returns an error if this container sees the processes of others. Those may
// have the same users as our servers, and would end with them.
func ownProcesses(proc string) error {
	first, err := os.ReadFile(filepath.Join(proc, "1/cgroup"))
	own, err2 := os.ReadFile(filepath.Join(proc, "self/cgroup"))
	if err := errors.Join(err, err2); err != nil {
		return err
	}
	if !bytes.Equal(first, own) {
		return errors.New("a DNS server needs a container with process IDs of its own")
	}
	return nil
}

// killAll kills all processes of a user. They may start others and stop what wants to end
// them meanwhile.
func killAll(user syscall.Credential) error {
	for deadline := time.Now().Add(knotStopTime); ; time.Sleep(10 * time.Millisecond) {
		// All at once, so that none can start another one in between. But this program has
		// their user, so they can stop it, even before it has begun.
		done := make(chan struct{})
		// essential: it only waits, and ends with the program
		go func() {
			defer close(done)
			c := exec.Command("/bin/kill", "-9", "-1") // not itself
			c.Env, c.SysProcAttr = []string{}, &syscall.SysProcAttr{Credential: &user}
			_ = c.Run() // it fails if there is none, and if they have used up all processes
		}()
		for waiting := true; waiting; {
			select {
			case <-done:
				waiting = false
			case <-time.After(killTime):
				killEach(user.Uid) // and with them the program that hangs
				if time.Now().After(deadline) {
					return errors.New("some of its processes do not end")
				}
			}
		}
		if killEach(user.Uid) == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("some of its processes do not end")
		}
	}
}

// killEach kills the processes of a user one by one, as root, whom they cannot stop. It
// returns how many there were.
func killEach(uid uint32) int {
	l := processes(uid)
	for _, pid := range l {
		if p, err := os.FindProcess(pid); err == nil {
			// The number may belong to another process since.
			if u, ok := userOf(strconv.Itoa(pid)); ok && u == uid {
				_ = p.Kill()
			}
			_ = p.Release()
		}
	}
	return len(l)
}

// processes returns those of a user that have not ended.
func processes(uid uint32) (out []int) {
	l, _ := filepath.Glob("/proc/[0-9]*") // the pattern is valid
	for _, dir := range l {
		name := filepath.Base(dir)
		if u, ok := userOf(name); !ok || u != uid {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, "stat"))
		state := string(b[bytes.LastIndex(b, []byte(") "))+1:])                                            // the name before may have any text
		if pid, err2 := strconv.Atoi(name); err == nil && err2 == nil && !strings.HasPrefix(state, " Z") { // that one only waits for its parent
			out = append(out, pid)
		}
	}
	return out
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
