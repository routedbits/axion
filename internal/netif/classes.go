package netif

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"syscall"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// QueueClass is a part of what an interface sends, with a rate of its own.
type QueueClass struct {
	Name string
	// Guaranteed and Maximum are in bits per second. Classes share what others leave over, those
	// with the lowest Priority first.
	Guaranteed, Maximum uint64
	Priority            uint32
}

const (
	classes    = "htb"
	classRoot  = 1<<16 | 1
	firstClass = 1<<16 | 0x10
	// sharing is how many bytes a class sends before it is the turn of the next one with the
	// same priority.
	sharing = 10 * 1514

	// The queue of a class. Cards join packets to up to 64 KiB. On a slow line, all others would
	// wait while such a one is sent. CAKE splits them, but needs ten times the memory.
	fairQueue = "fq_codel"
	slow      = 100e6 // bits per second

	fqCodelMemory  = 9 // TCA_FQ_CODEL_MEMORY_LIMIT
	cakeMemory     = 10
	cakeBestEffort = 3 // one class is enough
)

// ClassID is what packets need as their priority to get into a class, by its place.
func ClassID(i int) string { return fmt.Sprintf("1:%x", 0x10+i) }

// bytesPerSecond converts a rate. The kernel refuses those whose lower 32 bits are zero.
func bytesPerSecond(bits uint64) uint64 {
	n := bits / 8
	if n > 0 && n%(1<<32) == 0 {
		n--
	}
	return n
}

// SetClasses limits what an interface sends and shares it among classes. What belongs to none
// goes to the last one. Nothing is lost if only numbers change,
// unless the rate passes the limit for slow lines. Whatever is missing since a
// crash is added. It returns the number of the interface, which another one with the same name
// does not have.
func (Kernel) SetClasses(name string, rate uint64, want []QueueClass) (index int, err error) {
	err = withLink(name, func(l netlink.Link) error {
		index = l.Attrs().Index
		queues, err := listQueues()
		if err != nil {
			return err
		}
		have, err := classesOn(index)
		if err != nil {
			return err
		}
		leaves, shared := map[uint32]string{}, false
		for _, q := range queues {
			if q.index == index {
				leaves[q.parent] = q.kind
				shared = shared || q.parent == netlink.HANDLE_ROOT && q.kind == classes
			}
		}
		root := netlink.NewHtb(netlink.QdiscAttrs{LinkIndex: index, Handle: 1 << 16, Parent: netlink.HANDLE_ROOT})
		root.Defcls = 0x10 + uint32(len(want)) - 1
		build := !shared || len(have) != len(want)+1
		if build {
			if shared {
				if err := netlink.QdiscDel(root); err != nil {
					return fmt.Errorf("remove the old queue: %w", err)
				}
			}
			if err := netlink.QdiscReplace(root); err != nil {
				return fmt.Errorf("queue: %w", err)
			}
			have, leaves = nil, nil // gone with the old queue
		}
		err = fillClasses(index, rate, want, have, leaves)
		if err != nil && build {
			err = errors.Join(err, netlink.QdiscDel(root)) // it would stop everything without its classes
		}
		return err
	})
	return index, err
}

func fillClasses(index int, rate uint64, want []QueueClass, have map[uint32]*netlink.HtbClass, leaves map[uint32]string) error {
	set := func(handle, parent uint32, c QueueClass) (changed bool, err error) {
		least, most := bytesPerSecond(c.Guaranteed), bytesPerSecond(c.Maximum)
		if h := have[handle]; h != nil && h.Rate == least && h.Ceil == most && h.Prio == c.Priority {
			return false, nil
		}
		// What may be sent at once: a millisecond of the rate.
		burst := func(bytes uint64) uint32 { return uint32(max(bytes/1000, 1600)) }
		if err := netlink.ClassReplace(netlink.NewHtbClass(netlink.ClassAttrs{LinkIndex: index, Handle: handle, Parent: parent}, netlink.HtbClassAttrs{
			Rate: least * 8, Ceil: most * 8, Buffer: burst(least), Cbuffer: burst(most), Quantum: sharing, Prio: c.Priority,
		})); err != nil {
			return false, fmt.Errorf("class %s: %w", c.Name, err)
		}
		return true, nil
	}
	changed, err := set(classRoot, 1<<16, QueueClass{Name: "of the interface", Guaranteed: rate, Maximum: rate})
	if err != nil {
		return err
	}
	kind := fairQueue
	if rate < slow {
		kind = cake
	}
	for i, c := range want {
		handle := uint32(firstClass + i)
		if _, err := set(handle, classRoot, c); err != nil {
			return err
		}
		if !changed && leaves[handle] == kind {
			continue
		}
		if err := setLeaf(index, handle, kind, rate); err != nil {
			return fmt.Errorf("queue of class %s: %w", c.Name, err)
		}
	}
	return nil
}

// setLeaf gives a class its queue, or changes that.
func setLeaf(index int, class uint32, kind string, rate uint64) error {
	req := shaperRequest(unix.RTM_NEWQDISC, unix.NLM_F_CREATE|unix.NLM_F_REPLACE|unix.NLM_F_ACK, index, class)
	req.AddData(nl.NewRtAttr(nl.TCA_KIND, nl.ZeroTerminated(kind)))
	options := nl.NewRtAttr(nl.TCA_OPTIONS, nil)
	// No more waits than what the whole line can send in a quarter of a second.
	memory := uint32(min(max(rate/8/4, 256<<10), 4<<20))
	if kind == cake {
		options.AddRtAttr(cakeDiffserv, nl.Uint32Attr(cakeBestEffort))
		options.AddRtAttr(cakeMemory, nl.Uint32Attr(memory))
	} else {
		options.AddRtAttr(fqCodelMemory, nl.Uint32Attr(memory))
	}
	req.AddData(options)
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// queue is one that the kernel has.
type queue struct {
	index  int
	parent uint32
	kind   string
	attrs  map[uint16]syscall.NetlinkRouteAttr
}

func listQueues() ([]queue, error) {
	msgs, err := shaperRequest(unix.RTM_GETQDISC, unix.NLM_F_DUMP, 0, netlink.HANDLE_ROOT).Execute(unix.NETLINK_ROUTE, unix.RTM_NEWQDISC)
	if err != nil {
		return nil, fmt.Errorf("list queues: %w", err)
	}
	out := make([]queue, 0, len(msgs))
	for _, m := range msgs {
		tc := nl.DeserializeTcMsg(m)
		attrs, err := nl.ParseRouteAttrAsMap(m[nl.SizeofTcMsg:])
		if err != nil {
			return nil, fmt.Errorf("list queues: %w", err)
		}
		out = append(out, queue{int(tc.Ifindex), tc.Parent, strings.TrimRight(string(attrs[nl.TCA_KIND].Value), "\x00"), attrs})
	}
	return out, nil
}

// classesOn lists the classes of an interface by their handle.
func classesOn(index int) (map[uint32]*netlink.HtbClass, error) {
	l, err := netlink.ClassList(&netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Index: index}}, 0)
	for range 10 {
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
		l, err = netlink.ClassList(&netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Index: index}}, 0)
	}
	if err != nil {
		return nil, fmt.Errorf("list classes: %w", err)
	}
	out := map[uint32]*netlink.HtbClass{}
	for _, c := range l {
		if h, ok := c.(*netlink.HtbClass); ok {
			out[h.Handle] = h
		}
	}
	return out, nil
}

// addClasses adds the rates of its classes to a queue that shares them.
func (s *Shaping) addClasses(index int, queues map[uint32]ShapingClass) error {
	l, err := classesOn(index)
	if err != nil {
		return err
	}
	if root := l[classRoot]; root != nil {
		s.Rate = root.Rate * 8
	}
	for handle, c := range l {
		if handle < firstClass {
			continue
		}
		q := queues[handle]
		q.Name, q.Guaranteed, q.Maximum = ClassID(int(handle-firstClass)), c.Rate*8, c.Ceil*8
		q.place = int(handle - firstClass)
		s.Classes = append(s.Classes, q)
		s.Dropped += q.Dropped
	}
	slices.SortFunc(s.Classes, func(a, b ShapingClass) int { return cmp.Compare(b.place, a.place) })
	return nil
}

// queueOf reads what a queue of a class tells about itself.
func queueOf(stats []byte) (c ShapingClass) {
	o, err := nl.ParseRouteAttrAsMap(stats)
	if err != nil {
		return c
	}
	if b := o[nl.TCA_STATS_BASIC].Value; len(b) >= 12 {
		c.Bytes, c.Packets = binary.NativeEndian.Uint64(b), uint64(binary.NativeEndian.Uint32(b[8:]))
	}
	// If there are more than 32 bits of them.
	if b := o[nl.TCA_STATS_PKT64].Value; len(b) >= 8 {
		c.Packets = binary.NativeEndian.Uint64(b)
	}
	if q := o[nl.TCA_STATS_QUEUE].Value; len(q) >= 12 {
		c.Queued, c.Dropped = uint64(binary.NativeEndian.Uint32(q[4:])), uint64(binary.NativeEndian.Uint32(q[8:]))
	}
	return c
}
