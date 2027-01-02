package nat64

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Programs is the part that needs root: whoever uses it can translate between the two
// interfaces of this package, and nothing else. The zero value is ready.
type Programs struct {
	mu      sync.Mutex
	kernel  *kernel
	options Options
}

var errStopped = errors.New("NAT64 does not run")

// Start translates what passes between the interfaces, which must exist. With the same
// options, the clients stay known.
func (p *Programs) Start(o Options) error {
	if o.Prefix.Bits() != 96 || !o.Prefix.Addr().Is6() || o.Prefix != o.Prefix.Masked() {
		return fmt.Errorf("%s is not an IPv6 prefix of 96 bits", o.Prefix)
	}
	if o.Clients < 1 || o.Clients > MaxClients {
		return fmt.Errorf("%d clients are not from 1 to %d", o.Clients, MaxClients)
	}
	if o.Share < 1 || o.Share > o.Clients {
		return fmt.Errorf("%d clients of one network are not from 1 to %d", o.Share, o.Clients)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	outside, err := netlink.LinkByName(DeviceV4)
	if err != nil {
		return fmt.Errorf("%s: %w", DeviceV4, err)
	}
	inside, err := netlink.LinkByName(Device)
	if err != nil {
		return fmt.Errorf("%s: %w", Device, err)
	}
	running := attached(inside) && attached(outside)
	if p.kernel == nil && running {
		p.kernel, p.options = find(o), o // from before this process was started
	}
	if p.kernel != nil && p.options == o && running {
		return nil
	}
	// Both programs end first: two that do not share their tables must never run together, and
	// a later process would take them for a pair.
	if err := errors.Join(detach(outside), detach(inside), p.stop()); err != nil {
		return err
	}
	k, err := load(o)
	if err != nil {
		return err
	}
	if err := errors.Join(attach(outside, k.to4), attach(inside, k.to6)); err != nil {
		return errors.Join(err, detach(outside), detach(inside), k.close())
	}
	p.kernel, p.options = k, o
	return nil
}

// Stop frees the memory. The programs end with their interfaces.
func (p *Programs) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stop()
}

func (p *Programs) stop() error {
	old := p.kernel
	p.kernel = nil
	return old.close()
}

// Forget removes clients that have been silent for some time, and returns the state. In
// networks that have almost their share, Patience is enough.
func (p *Programs) Forget(idle time.Duration) (Status, error) {
	if idle < Patience {
		return Status{}, fmt.Errorf("%v is less than %v", idle, Patience)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.kernel == nil {
		return Status{}, errStopped
	}
	l, err := p.kernel.list()
	if err != nil {
		return Status{}, err
	}
	s := Status{Clients: len(l), Limit: p.options.Clients, Share: p.options.Share}
	networks := map[[networkSize]byte]uint64{}
	for _, c := range l {
		a := c.Address.As16()
		networks[[networkSize]byte(a[:])]++
	}
	crowded := map[[networkSize]byte]bool{}
	for network, n := range networks {
		crowded[network] = Almost(int(n), p.options.Share)
	}
	for _, c := range l {
		a, in := c.Address.As16(), c.Inside.As4()
		network, silent := [networkSize]byte(a[:]), time.Duration(c.Idle)*time.Second
		if silent < idle && (silent < Patience || !crowded[network]) {
			continue
		}
		networks[network]--
		// In this order, a packet in between gets a new address.
		if err := errors.Join(p.kernel.remove(mapClients, a[:]), p.kernel.remove(mapHosts, in[:])); err != nil {
			return s, err
		}
		s.Clients--
	}
	for _, n := range networks {
		s.Largest = max(s.Largest, int(n))
	}
	if err := p.kernel.count(networks); err != nil {
		return s, err
	}
	for i, n := range []*uint64{&s.Unsupported, &s.Full, &s.Unknown, &s.Crowded} {
		if *n, err = p.kernel.dropped(i); err != nil {
			return s, err
		}
	}
	return s, nil
}

// Clients lists those that are known.
func (p *Programs) Clients() ([]Client, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.kernel == nil {
		return nil, errStopped
	}
	return p.kernel.list()
}

// list reads the clients. Those that come or go meanwhile may be missing.
func (k *kernel) list() ([]Client, error) {
	now := uint32(0)
	var t unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &t); err != nil {
		return nil, err
	}
	now = uint32(t.Sec)
	out := []Client{}
	var last, key [4]byte
	value := make([]byte, hostSize)
	from := []byte(nil)
	for len(out) < MaxClients { // it starts again if the last one was removed
		err := k.element(unix.BPF_MAP_GET_NEXT_KEY, mapHosts, from, key[:])
		if errors.Is(err, unix.ENOENT) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("list the clients of NAT64: %w", err)
		}
		last = key
		from = last[:]
		if k.element(unix.BPF_MAP_LOOKUP_ELEM, mapHosts, key[:], value) != nil {
			continue // gone
		}
		c := Client{Address: netip.AddrFrom16([16]byte(value)), Inside: netip.AddrFrom4(key)}
		seen := binary.NativeEndian.Uint32(value[16:])
		// It may have sent something, and got nothing back.
		a := c.Address.As16()
		sent := make([]byte, clientSize)
		if k.element(unix.BPF_MAP_LOOKUP_ELEM, mapClients, a[:], sent) == nil {
			if s := binary.NativeEndian.Uint32(sent[4:]); int32(s-seen) > 0 {
				seen = s
			}
		}
		c.Idle = int(max(int32(now-seen), 0))
		out = append(out, c)
	}
	return out, nil
}

// count writes how many clients each network has. The programs only add to the numbers. If
// one comes at the same time, it may not be counted until the next round.
func (k *kernel) count(networks map[[networkSize]byte]uint64) error {
	var known [][networkSize]byte
	var from []byte
	for len(known) < MaxClients {
		var key [networkSize]byte
		err := k.element(unix.BPF_MAP_GET_NEXT_KEY, mapNetworks, from, key[:])
		if errors.Is(err, unix.ENOENT) {
			break
		}
		if err != nil {
			return fmt.Errorf("list the networks of NAT64: %w", err)
		}
		known, from = append(known, key), key[:]
	}
	have := make([]byte, 8)
	for _, key := range known {
		n := networks[key]
		if n == 0 {
			if err := k.remove(mapNetworks, key[:]); err != nil {
				return err
			}
			continue
		}
		if k.element(unix.BPF_MAP_LOOKUP_ELEM, mapNetworks, key[:], have) == nil && binary.NativeEndian.Uint64(have) != n {
			if err := k.update(mapNetworks, key[:], binary.NativeEndian.AppendUint64(nil, n)); err != nil {
				return err
			}
		}
	}
	return nil
}

// dropped adds up what all processors have counted.
func (k *kernel) dropped(reason int) (n uint64, err error) {
	cpus, err := possibleCPUs()
	if err != nil {
		return 0, err
	}
	b := make([]byte, 8*cpus)
	err = k.element(unix.BPF_MAP_LOOKUP_ELEM, mapDrops, binary.NativeEndian.AppendUint32(nil, uint32(reason)), b)
	for ; len(b) > 0; b = b[8:] {
		n += binary.NativeEndian.Uint64(b)
	}
	return n, err
}

// attach runs a program for all packets that arrive on an interface. It replaces the one
// that was there.
func attach(l netlink.Link, program int) error {
	index := l.Attrs().Index
	err := netlink.QdiscReplace(&netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{
		LinkIndex: index, Parent: netlink.HANDLE_CLSACT, Handle: netlink.MakeHandle(0xffff, 0),
	}})
	if err == nil {
		err = netlink.FilterReplace(&netlink.BpfFilter{
			FilterAttrs: netlink.FilterAttrs{LinkIndex: index, Parent: netlink.HANDLE_MIN_INGRESS, Handle: 1, Priority: 1, Protocol: unix.ETH_P_ALL},
			Fd:          program, Name: filterName, DirectAction: true,
		})
	}
	if err != nil {
		return fmt.Errorf("translate on %s: %w", l.Attrs().Name, err)
	}
	return nil
}

// detach ends the program of an interface, if it has one.
func detach(l netlink.Link) error {
	if !attached(l) {
		return nil
	}
	err := netlink.QdiscDel(&netlink.Clsact{QdiscAttrs: netlink.QdiscAttrs{
		LinkIndex: l.Attrs().Index, Parent: netlink.HANDLE_CLSACT, Handle: netlink.MakeHandle(0xffff, 0),
	}})
	if err != nil {
		return fmt.Errorf("stop translating on %s: %w", l.Attrs().Name, err)
	}
	return nil
}

const filterName = "nat64"

// attached tells whether one of the programs runs on an interface.
func attached(l netlink.Link) bool {
	filters, _ := netlink.FilterList(l, netlink.HANDLE_MIN_INGRESS) // without, it is attached again
	for _, f := range filters {
		if b, ok := f.(*netlink.BpfFilter); ok && b.Name == filterName {
			return true
		}
	}
	return false
}
