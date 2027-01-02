package nat64

import (
	"bytes"
	"crypto/rand"
	_ "embed" // the programs
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// From bpf/translate.c, see "make nat64".
var (
	//go:embed bpf/to4.bin
	to4 []byte
	//go:embed bpf/to6.bin
	to6 []byte
)

// The maps, in the order of bpf/translate.c.
const (
	mapOptions = iota
	mapClients
	mapHosts
	mapNext
	mapDrops
	mapScratch
	mapNetworks
	mapCount
)

const (
	instruction = 8 // bytes
	loadNumber  = unix.BPF_LD | unix.BPF_IMM | unix.BPF_DW
	// Signals are rare, and checking a program takes some milliseconds.
	loadAttempts = 10
	reasons      = 4 // why packets are dropped: not supported, full, unknown, crowded
)

// kernel is the two programs and what they share. They end with the last descriptor and
// the interfaces that they are attached to.
type kernel struct {
	maps     [mapCount]int
	to4, to6 int
}

// mapAttributes is the beginning of union bpf_attr for maps.
type mapAttributes struct {
	kind, key, value, entries, flags uint32
	_                                [2]uint32
	name                             [16]byte
}

var mapNames = [mapCount]string{"nat64_options", "nat64_clients", "nat64_hosts", "nat64_next", "nat64_drops", "nat64_scratch", "nat64_networks"}

func load(o Options) (*kernel, error) {
	k := &kernel{to4: -1, to6: -1}
	for i := range k.maps {
		k.maps[i] = -1
	}
	n := uint32(o.Clients)
	for i, a := range [mapCount]mapAttributes{
		mapOptions:  {kind: unix.BPF_MAP_TYPE_ARRAY, key: 4, value: optionsSize, entries: 1},
		mapClients:  {kind: unix.BPF_MAP_TYPE_HASH, key: 16, value: clientSize, entries: n, flags: unix.BPF_F_NO_PREALLOC},
		mapHosts:    {kind: unix.BPF_MAP_TYPE_HASH, key: 4, value: hostSize, entries: n, flags: unix.BPF_F_NO_PREALLOC},
		mapNext:     {kind: unix.BPF_MAP_TYPE_ARRAY, key: 4, value: 8, entries: 1},
		mapDrops:    {kind: unix.BPF_MAP_TYPE_PERCPU_ARRAY, key: 4, value: 8, entries: reasons},
		mapScratch:  {kind: unix.BPF_MAP_TYPE_PERCPU_ARRAY, key: 4, value: 256, entries: 1},
		mapNetworks: {kind: unix.BPF_MAP_TYPE_HASH, key: networkSize, value: 8, entries: n, flags: unix.BPF_F_NO_PREALLOC},
	} {
		copy(a.name[:15], mapNames[i])
		fd, err := bpf(unix.BPF_MAP_CREATE, unsafe.Pointer(&a), unsafe.Sizeof(a))
		if errors.Is(err, unix.EPERM) {
			return nil, errors.Join(errRights, k.close())
		}
		if err != nil {
			return nil, errors.Join(fmt.Errorf("create a table for NAT64: %w", err), k.close())
		}
		k.maps[i] = fd
	}
	err := k.update(mapOptions, zero, o.encode())
	if err == nil {
		// Connections from before may still be known to the kernel, so begin elsewhere.
		start := make([]byte, 8)
		_, _ = rand.Read(start) // never fails
		err = k.update(mapNext, zero, start)
	}
	if err == nil {
		k.to4, err = k.program("nat64_to4", to4)
	}
	if err == nil {
		k.to6, err = k.program("nat64_to6", to6)
	}
	if err != nil {
		return nil, errors.Join(err, k.close())
	}
	return k, nil
}

var zero = make([]byte, 4) // the only key of some maps

// Sizes of values, see the structures in bpf/translate.c.
const (
	optionsSize = 28
	clientSize  = 8
	hostSize    = 24
	networkSize = 8 // the first half of an address
)

// encode writes struct options.
func (o Options) encode() []byte {
	prefix, router := o.Prefix.Addr().As16(), Inside.Addr().Next().As4()
	b := append([]byte{}, prefix[:12]...)
	// Not the first address, and not the one of routers.
	b = binary.NativeEndian.AppendUint32(b, number(Inside.Addr())+2)
	b = binary.NativeEndian.AppendUint32(b, 1<<(32-Inside.Bits())-3)
	share := uint32(math.MaxUint32)
	if o.Share < o.Clients { // otherwise only the limit of all counts, also in the reason to drop
		share = uint32(o.Share)
	}
	return binary.NativeEndian.AppendUint32(append(b, router[:]...), share)
}

func number(a netip.Addr) uint32 { b := a.As4(); return binary.BigEndian.Uint32(b[:]) }

// program loads one of the programs, whose instructions have numbers of maps in them.
func (k *kernel) program(name string, file []byte) (int, error) {
	code := append([]byte{}, file...)
	for i := 0; i+instruction <= len(code); i += instruction {
		if c := code[i:]; c[0] == loadNumber && c[1]>>4 == unix.BPF_PSEUDO_MAP_FD {
			binary.LittleEndian.PutUint32(c[4:], uint32(k.maps[binary.LittleEndian.Uint32(c[4:])]))
		}
	}
	license := []byte("GPL\x00")
	a := struct {
		kind, count    uint32
		code, license  unsafe.Pointer
		level, size    uint32
		log            unsafe.Pointer
		version, flags uint32
		name           [16]byte
		_              [80]byte
	}{kind: unix.BPF_PROG_TYPE_SCHED_CLS, count: uint32(len(code) / instruction), code: unsafe.Pointer(&code[0]), license: unsafe.Pointer(&license[0])}
	copy(a.name[:15], name)
	try := func() (fd int, err error) {
		// While it checks a program, the kernel gives up if there is a signal for the thread, and
		// the Go runtime sends some to its own threads. So that says nothing about the program.
		for range loadAttempts {
			if fd, err = bpf(unix.BPF_PROG_LOAD, unsafe.Pointer(&a), unsafe.Sizeof(a)); !errors.Is(err, unix.EAGAIN) {
				break
			}
		}
		return fd, err
	}
	fd, err := try()
	if err == nil {
		return fd, nil
	}
	if errors.Is(err, unix.EPERM) {
		return -1, errRights
	}
	// Once more, to learn why.
	log := make([]byte, 1<<20)
	a.level, a.size, a.log = 1, uint32(len(log)), unsafe.Pointer(&log[0])
	if fd, err := try(); err == nil {
		return fd, nil // whatever it was, it is over
	}
	lines := strings.Split(strings.TrimSpace(unix.ByteSliceToString(log)), "\n")
	return -1, fmt.Errorf("the kernel refuses to translate: %w: %s", err, strings.Join(lines[max(0, len(lines)-25):], "; "))
}

var errRights = errors.New("NAT64 needs the capabilities BPF and NET_ADMIN")

// find returns what an earlier process has loaded with the same options, or nil. That only
// works with all rights, as the kernel lets nobody else look for it. In a container, the
// interfaces go away together with the process.
func find(o Options) *kernel {
	k := &kernel{to4: -1, to6: -1}
	for i := range k.maps {
		k.maps[i] = -1
	}
	for id := uint32(0); ; {
		a := struct{ start, next, flags uint32 }{start: id}
		if _, err := bpf(unix.BPF_MAP_GET_NEXT_ID, unsafe.Pointer(&a), unsafe.Sizeof(a)); err != nil {
			break // that was the last
		}
		id = a.next
		get := struct{ id, next, flags uint32 }{id: id}
		fd, err := bpf(unix.BPF_MAP_GET_FD_BY_ID, unsafe.Pointer(&get), unsafe.Sizeof(get))
		if err != nil {
			continue
		}
		// struct bpf_map_info
		var info struct {
			kind, id, key, value, entries, flags uint32
			name                                 [16]byte
		}
		ask := struct {
			fd, size uint32
			info     unsafe.Pointer
		}{uint32(fd), uint32(unsafe.Sizeof(info)), unsafe.Pointer(&info)}
		_, err = bpf(unix.BPF_OBJ_GET_INFO_BY_FD, unsafe.Pointer(&ask), unsafe.Sizeof(ask))
		i := slices.Index(mapNames[:], unix.ByteSliceToString(info.name[:]))
		if err != nil || i < 0 || i == mapClients && info.entries != uint32(o.Clients) {
			_ = unix.Close(fd)
			continue
		}
		if k.maps[i] >= 0 { // the later one counts
			_ = unix.Close(k.maps[i])
		}
		k.maps[i] = fd
	}
	have := make([]byte, optionsSize)
	if slices.Contains(k.maps[:], -1) || k.element(unix.BPF_MAP_LOOKUP_ELEM, mapOptions, zero, have) != nil || !bytes.Equal(have, o.encode()) {
		_ = k.close()
		return nil
	}
	return k
}

func (k *kernel) close() error {
	if k == nil {
		return nil
	}
	var errs []error
	for _, fd := range append(k.maps[:], k.to4, k.to6) {
		if fd >= 0 {
			errs = append(errs, unix.Close(fd))
		}
	}
	return errors.Join(errs...)
}

type element struct {
	table uint32
	_     uint32
	key   unsafe.Pointer
	value unsafe.Pointer // or the next key
	flags uint64
}

func (k *kernel) element(command uintptr, table int, key, value []byte) error {
	e := element{table: uint32(k.maps[table])}
	if key != nil {
		e.key = unsafe.Pointer(&key[0])
	}
	if value != nil {
		e.value = unsafe.Pointer(&value[0])
	}
	_, err := bpf(command, unsafe.Pointer(&e), unsafe.Sizeof(e))
	return err
}

func (k *kernel) update(table int, key, value []byte) error {
	return k.element(unix.BPF_MAP_UPDATE_ELEM, table, key, value)
}

// remove does nothing if there is no such key.
func (k *kernel) remove(table int, key []byte) error {
	if err := k.element(unix.BPF_MAP_DELETE_ELEM, table, key, nil); !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

// possibleCPUs is how many values there are in a map with one for each processor.
func possibleCPUs() (int, error) {
	b, err := os.ReadFile("/sys/devices/system/cpu/possible")
	if err != nil {
		return 0, err
	}
	s := strings.TrimSpace(string(b)) // such as 0-3
	n, err := strconv.Atoi(s[strings.LastIndexAny(s, "-,")+1:])
	return n + 1, err
}

func bpf(command uintptr, attributes unsafe.Pointer, size uintptr) (int, error) {
	r, _, errno := unix.Syscall(unix.SYS_BPF, command, uintptr(attributes), size)
	runtime.KeepAlive(attributes)
	if errno != 0 {
		return -1, errno
	}
	return int(r), nil
}
