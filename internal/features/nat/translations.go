package nat

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"syscall"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// Translation is a connection with an address or port that is replaced.
type Translation struct {
	Protocol string `json:"protocol"`
	// As the packet arrived that started it.
	Source      End `json:"source"`
	Destination End `json:"destination"`
	// What replaces them, nil if they stay as they are.
	NewSource      *End   `json:"translated_source,omitempty"`
	NewDestination *End   `json:"translated_destination,omitempty"`
	State          string `json:"state"`
	// Expires is when it is forgotten without another packet, in seconds.
	Expires uint32 `json:"expires_seconds"`
}

// End is one end of a connection.
type End struct {
	Address netip.Addr `json:"address"`
	Port    uint16     `json:"port,omitzero"` // of protocols that have some
}

func (e End) String() string {
	if e.Port == 0 {
		return e.Address.String()
	}
	return netip.AddrPortFrom(e.Address, e.Port).String()
}

// involves tells whether one of the addresses is in a prefix.
func (t Translation) involves(p netip.Prefix) bool {
	return slices.ContainsFunc([]*End{&t.Source, &t.Destination, t.NewSource, t.NewDestination}, func(e *End) bool {
		return e != nil && p.Contains(e.Address)
	})
}

// From linux/netfilter/nfnetlink_conntrack.h and nf_conntrack_common.h, as far
// as package nl does not have it.
const (
	ctaStatusMask = 26
	ctaProtoState = 1

	seenReply = 1 << 1
	srcNAT    = 1 << 4
	dstNAT    = 1 << 5
)

// Translations lists up to limit active translations. If the prefix is valid,
// one of the addresses must be in it. more tells whether there are others.
//
// The kernel leaves out all connections that are not translated, and only
// what is returned is kept in memory.
func (f *Feature) Translations(within netip.Prefix, limit int) (out []Translation, more bool, err error) {
	out = []Translation{}
	clients := map[netip.Addr]netip.Addr{}
	if f.Clients != nil {
		l, err := f.Clients()
		if err != nil {
			return nil, false, err
		}
		for _, c := range l {
			clients[c.Inside] = c.Address
		}
	}
	// It can only compare all bits of a mask, so ask for one kind after the other.
	for _, x := range []struct{ status, mask uint32 }{{srcNAT, srcNAT}, {dstNAT, srcNAT | dstNAT}} {
		req := nl.NewNetlinkRequest(unix.NFNL_SUBSYS_CTNETLINK<<8|nl.IPCTNL_MSG_CT_GET, unix.NLM_F_DUMP)
		req.AddData(&nl.Nfgenmsg{NfgenFamily: unix.AF_UNSPEC, Version: nl.NFNETLINK_V0})
		req.AddData(nl.NewRtAttr(nl.CTA_STATUS, binary.BigEndian.AppendUint32(nil, x.status)))
		req.AddData(nl.NewRtAttr(ctaStatusMask, binary.BigEndian.AppendUint32(nil, x.mask)))
		var broken error
		err := req.ExecuteIter(unix.NETLINK_NETFILTER, 0, func(msg []byte) bool {
			t, status, err := parseConnection(msg)
			// To its user, the client has its own address and not the one in between.
			if a, ok := clients[t.Source.Address]; ok {
				t.Source.Address = a
			}
			switch {
			case err != nil:
				broken = err
				return false
			case status&x.mask != x.status: // kernels before 5.17 return all
			case within.IsValid() && !t.involves(within):
			case len(out) == limit:
				more = true
				return false
			default:
				out = append(out, t)
			}
			return true
		})
		if errors.Is(err, unix.EINVAL) {
			return nil, false, errors.New("the kernel cannot list connections, module nf_conntrack_netlink")
		}
		if err := errors.Join(err, broken); err != nil {
			return nil, false, fmt.Errorf("list connections: %w", err)
		}
	}
	slices.SortFunc(out, func(a, b Translation) int {
		if c := compareEnds(a.Source, b.Source); c != 0 {
			return c
		}
		return compareEnds(a.Destination, b.Destination)
	})
	return out, more, nil
}

func compareEnds(a, b End) int {
	return netip.AddrPortFrom(a.Address, a.Port).Compare(netip.AddrPortFrom(b.Address, b.Port))
}

var errMessage = errors.New("unexpected message from the kernel")

// attributes parses netlink attributes by their type. Values too short to be
// used are left out.
func attributes(b []byte, least map[uint16]int) (map[uint16][]byte, error) {
	const header = 4
	out := map[uint16][]byte{}
	for len(b) >= header {
		size := int(binary.NativeEndian.Uint16(b))
		if size < header || size > len(b) {
			return nil, errMessage
		}
		if kind := binary.NativeEndian.Uint16(b[2:]) & nl.NLA_TYPE_MASK; size-header >= least[kind] {
			out[kind] = b[header:size]
		}
		b = b[min((size+3)&^3, len(b)):] // the padding of the last one may be missing
	}
	return out, nil
}

func parseConnection(msg []byte) (t Translation, status uint32, err error) {
	if len(msg) < nl.SizeofNfgenmsg {
		return t, 0, errMessage
	}
	a, err := attributes(msg[nl.SizeofNfgenmsg:], map[uint16]int{nl.CTA_STATUS: 4, nl.CTA_TIMEOUT: 4})
	if err != nil {
		return t, 0, err
	}
	proto, from, to, err := parseTuple(a[nl.CTA_TUPLE_ORIG])
	if err != nil {
		return t, 0, err
	}
	// Answers come from the new destination, and go to the new source.
	_, newTo, newFrom, err := parseTuple(a[nl.CTA_TUPLE_REPLY])
	if err != nil {
		return t, 0, err
	}
	if v := a[nl.CTA_STATUS]; v != nil {
		status = binary.BigEndian.Uint32(v)
	}
	t = Translation{Protocol: protocolName(proto), Source: from, Destination: to, State: "unanswered"}
	if newFrom != from {
		t.NewSource = &newFrom
	}
	if newTo != to {
		t.NewDestination = &newTo
	}
	if v := a[nl.CTA_TIMEOUT]; v != nil {
		t.Expires = binary.BigEndian.Uint32(v)
	}
	if status&seenReply != 0 {
		t.State = "answered"
	}
	if proto == syscall.IPPROTO_TCP {
		info, err := attributes(a[nl.CTA_PROTOINFO], nil)
		if err != nil {
			return t, 0, err
		}
		tcp, err := attributes(info[nl.CTA_PROTOINFO_TCP], map[uint16]int{ctaProtoState: 1})
		if err != nil {
			return t, 0, err
		}
		if v := tcp[ctaProtoState]; v != nil && int(v[0]) < len(tcpStates) {
			t.State = tcpStates[v[0]]
		}
	}
	return t, status, nil
}

var tcpStates = []string{"none", "syn-sent", "syn-received", "established", "fin-wait", "close-wait", "last-ack", "time-wait", "closed", "syn-sent"}

func protocolName(n uint8) string {
	// The names of the configuration.
	if name := map[uint8]string{
		syscall.IPPROTO_TCP: "tcp", syscall.IPPROTO_UDP: "udp", syscall.IPPROTO_SCTP: "sctp", syscall.IPPROTO_ICMP: "icmp",
		syscall.IPPROTO_ICMPV6: "icmpv6", syscall.IPPROTO_GRE: "gre", syscall.IPPROTO_ESP: "esp",
	}[n]; name != "" {
		return name
	}
	return strconv.Itoa(int(n))
}

func parseTuple(b []byte) (proto uint8, from, to End, err error) {
	fail := func() (uint8, End, End, error) { return 0, End{}, End{}, errMessage }
	a, err := attributes(b, nil)
	if err != nil {
		return fail()
	}
	ips, err := attributes(a[nl.CTA_TUPLE_IP], nil)
	if err != nil {
		return fail()
	}
	p, err := attributes(a[nl.CTA_TUPLE_PROTO], map[uint16]int{nl.CTA_PROTO_NUM: 1, nl.CTA_PROTO_SRC_PORT: 2, nl.CTA_PROTO_DST_PORT: 2})
	if err != nil || p[nl.CTA_PROTO_NUM] == nil {
		return fail()
	}
	end := func(v4, v6, port uint16) (e End, ok bool) {
		v := ips[v4]
		if v == nil {
			v = ips[v6]
		}
		if e.Address, ok = netip.AddrFromSlice(v); ok && p[port] != nil {
			e.Port = binary.BigEndian.Uint16(p[port])
		}
		return e, ok
	}
	from, ok1 := end(nl.CTA_IP_V4_SRC, nl.CTA_IP_V6_SRC, nl.CTA_PROTO_SRC_PORT)
	to, ok2 := end(nl.CTA_IP_V4_DST, nl.CTA_IP_V6_DST, nl.CTA_PROTO_DST_PORT)
	if !ok1 || !ok2 {
		return fail()
	}
	return p[nl.CTA_PROTO_NUM][0], from, to, nil
}
