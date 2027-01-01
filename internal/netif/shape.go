package netif

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// Shaping is the state of a queue that limits what an interface sends.
type Shaping struct {
	Rate    uint64 `json:"bits_per_second"`
	Dropped uint64 `json:"dropped_packets"`
	Queued  uint64 `json:"queued_bytes"`
}

// CAKE shares the rate fairly between hosts and flows, keeps queues short, and
// lets packets marked as important go first. BIRD marks those of BGP.
const (
	cake         = "cake"
	cakeBaseRate = 2 // TCA_CAKE_BASE_RATE64, in bytes per second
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
			req.AddData(options)
		}
		_, err := req.Execute(unix.NETLINK_ROUTE, 0)
		return err
	})
}

// shapers lists the queues made by SetShaping by the index of the interface.
func shapers() (map[int]*Shaping, error) {
	msgs, err := whole(func() ([][]byte, error) {
		return shaperRequest(unix.RTM_GETQDISC, unix.NLM_F_DUMP, 0).Execute(unix.NETLINK_ROUTE, unix.RTM_NEWQDISC)
	})
	if err != nil {
		return nil, fmt.Errorf("list queues: %w", err)
	}
	out := map[int]*Shaping{}
	for _, m := range msgs {
		tc := nl.DeserializeTcMsg(m)
		if tc.Parent != netlink.HANDLE_ROOT {
			continue
		}
		attrs, err := nl.ParseRouteAttrAsMap(m[nl.SizeofTcMsg:])
		if err != nil {
			return nil, fmt.Errorf("list queues: %w", err)
		}
		if strings.TrimRight(string(attrs[nl.TCA_KIND].Value), "\x00") != cake {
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
		}
		out[int(tc.Ifindex)] = s
	}
	return out, nil
}
