package netif

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// Shaping is the state of a queue that limits what an interface sends.
type Shaping struct {
	Rate    uint64 `json:"bits_per_second"`
	Dropped uint64 `json:"dropped_packets"`
	Queued  uint64 `json:"queued_bytes"`
	// Classes are in the order of their importance, the least one first.
	Classes []ShapingClass `json:"classes,omitempty"`
}

// ShapingClass is traffic that the queue treats alike, by its DSCP.
type ShapingClass struct {
	Name string `json:"name"` // see shapingClasses, or of the configuration
	// Guaranteed and Maximum are the rates of configured classes, in bits per second.
	Guaranteed uint64 `json:"guaranteed_rate,omitempty"`
	Maximum    uint64 `json:"maximum_rate,omitempty"`
	// Packets and Bytes have come to the queue. The kernel calls them sent, but those that
	// it drops are among them. In configured classes, they are not.
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
	Dropped uint64 `json:"dropped_packets"`
	Queued  uint64 `json:"queued_bytes"`
	// Delay is the time in the queue, average of the last packets that were sent. It is not known
	// in configured classes.
	Delay time.Duration `json:"delay_ns,omitempty"`

	place int
}

// shapingClasses are those of CAKE in the mode diffserv4.
var shapingClasses = []string{"background", "normal", "video", "voice"}

// CAKE shares the rate fairly between hosts and flows, keeps queues short, and
// lets packets marked as important go first. BIRD marks those of BGP.
const (
	cake         = "cake"
	cakeBaseRate = 2 // TCA_CAKE_BASE_RATE64, in bytes per second
	cakeDiffserv = 3 // TCA_CAKE_DIFFSERV_MODE
	diffserv4    = 1 // CAKE_DIFFSERV_DIFFSERV4

	cakeTins       = 10 // TCA_CAKE_STATS_TIN_STATS
	cakeTinPackets = 2  // TCA_CAKE_TIN_STATS_SENT_PACKETS
	cakeTinBytes   = 3
	cakeTinDropped = 4
	cakeTinQueued  = 11 // TCA_CAKE_TIN_STATS_BACKLOG_BYTES
	cakeTinDelay   = 19 // TCA_CAKE_TIN_STATS_AVG_DELAY_US
)

func shaperRequest(command, flags, index int) *nl.NetlinkRequest {
	req := nl.NewNetlinkRequest(command, flags)
	req.AddData(&nl.TcMsg{Family: nl.FAMILY_ALL, Ifindex: int32(index), Parent: netlink.HANDLE_ROOT})
	return req
}

// SetShaping implements Backend.
func (Kernel) SetShaping(name string, rate uint64) error {
	return withLink(name, func(l netlink.Link) error {
		command, flags := unix.RTM_NEWQDISC, unix.NLM_F_CREATE|unix.NLM_F_REPLACE|unix.NLM_F_ACK
		if rate == 0 {
			command, flags = unix.RTM_DELQDISC, unix.NLM_F_ACK // the default queue returns
		}
		req := shaperRequest(command, flags, l.Attrs().Index)
		if rate > 0 {
			req.AddData(nl.NewRtAttr(nl.TCA_KIND, nl.ZeroTerminated(cake)))
			options := nl.NewRtAttr(nl.TCA_OPTIONS, nil)
			options.AddRtAttr(cakeBaseRate, nl.Uint64Attr(rate/8))
			options.AddRtAttr(cakeDiffserv, nl.Uint32Attr(diffserv4))
			req.AddData(options)
		}
		_, err := req.Execute(unix.NETLINK_ROUTE, 0)
		return err
	})
}

// shapers lists the queues made by SetShaping and SetClasses by the index of the interface.
func shapers() (map[int]*Shaping, error) {
	msgs, err := shaperRequest(unix.RTM_GETQDISC, unix.NLM_F_DUMP, 0).Execute(unix.NETLINK_ROUTE, unix.RTM_NEWQDISC)
	if err != nil {
		return nil, fmt.Errorf("list queues: %w", err)
	}
	out := map[int]*Shaping{}
	shared, queues := map[int]bool{}, map[int]map[uint32]ShapingClass{}
	for _, m := range msgs {
		tc := nl.DeserializeTcMsg(m)
		attrs, err := nl.ParseRouteAttrAsMap(m[nl.SizeofTcMsg:])
		if err != nil {
			return nil, fmt.Errorf("list queues: %w", err)
		}
		kind := strings.TrimRight(string(attrs[nl.TCA_KIND].Value), "\x00")
		if kind == classQueue && tc.Parent >= firstClass && tc.Parent>>16 == 1 {
			if queues[int(tc.Ifindex)] == nil {
				queues[int(tc.Ifindex)] = map[uint32]ShapingClass{}
			}
			queues[int(tc.Ifindex)][tc.Parent] = queueOf(attrs[nl.TCA_STATS2].Value)
		}
		if tc.Parent != netlink.HANDLE_ROOT || kind != cake && kind != classes {
			continue
		}
		if shared[int(tc.Ifindex)] = kind == classes; kind == classes {
			out[int(tc.Ifindex)] = &Shaping{Queued: queueOf(attrs[nl.TCA_STATS2].Value).Queued}
			continue
		}
		s := &Shaping{}
		if o, err := nl.ParseRouteAttrAsMap(attrs[nl.TCA_OPTIONS].Value); err == nil && len(o[cakeBaseRate].Value) == 8 {
			s.Rate = binary.NativeEndian.Uint64(o[cakeBaseRate].Value) * 8
		}
		// struct gnet_stats_queue: qlen, backlog, drops, ...
		if o, err := nl.ParseRouteAttrAsMap(attrs[nl.TCA_STATS2].Value); err == nil && len(o[nl.TCA_STATS_QUEUE].Value) >= 12 {
			q := o[nl.TCA_STATS_QUEUE].Value
			s.Queued, s.Dropped = uint64(binary.NativeEndian.Uint32(q[4:])), uint64(binary.NativeEndian.Uint32(q[8:]))
			s.Classes = classesOf(o[nl.TCA_STATS_APP].Value)
		}
		out[int(tc.Ifindex)] = s
	}
	for index, s := range out {
		if shared[index] {
			if err := s.addClasses(index, queues[index]); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// classesOf reads what CAKE tells about its classes.
func classesOf(stats []byte) []ShapingClass {
	all, err := nl.ParseRouteAttrAsMap(stats)
	if err != nil {
		return nil
	}
	tins, err := nl.ParseRouteAttr(all[cakeTins].Value)
	if err != nil || len(tins) != len(shapingClasses) {
		return nil // of an older process, in another mode
	}
	slices.SortFunc(tins, func(a, b syscall.NetlinkRouteAttr) int {
		return cmp.Compare(a.Attr.Type&nl.NLA_TYPE_MASK, b.Attr.Type&nl.NLA_TYPE_MASK)
	})
	out := make([]ShapingClass, len(tins))
	for i, t := range tins {
		v, err := nl.ParseRouteAttrAsMap(t.Value)
		if err != nil {
			return nil
		}
		number := func(key uint16) uint64 {
			switch b := v[key].Value; len(b) {
			case 4:
				return uint64(binary.NativeEndian.Uint32(b))
			case 8:
				return binary.NativeEndian.Uint64(b)
			}
			return 0
		}
		out[i] = ShapingClass{
			Name: shapingClasses[i], Packets: number(cakeTinPackets), Bytes: number(cakeTinBytes), Dropped: number(cakeTinDropped),
			Queued: number(cakeTinQueued), Delay: time.Duration(number(cakeTinDelay)) * time.Microsecond,
		}
	}
	return out
}
