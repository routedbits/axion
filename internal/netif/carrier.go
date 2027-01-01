package netif

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"regexp"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"github.com/routedbits/axion/internal/vrf"
)

// Kinds of tunnels that only put a header in front of a packet.
const (
	GRE  = "gre"
	IPIP = "ipip"
)

// Carrier describes the packets that carry such a tunnel.
type Carrier struct {
	Local    netip.Addr `json:"local,omitzero"` // the address of the route if it is missing
	Remote   netip.Addr `json:"remote"`
	Key      uint32     `json:"key,omitempty"` // GRE only, 0 for none
	Instance string     `json:"instance,omitempty"`
}

// Attributes of the kernel, see linux/if_tunnel.h. The netlink package does not
// have all of them.
const (
	greLink      = 1
	greInFlags   = 2
	greOutFlags  = 3
	greInKey     = 4
	greOutKey    = 5
	greLocal     = 6
	greRemote    = 7
	greTTL       = 8
	greTOS       = 9
	grePMTU      = 10
	greFlags     = 13
	ipLink       = 1
	ipLocal      = 2
	ipRemote     = 3
	ipTTL        = 4
	ipTOS        = 5
	ipFlags      = 8
	ipProtocol   = 9
	ipPMTU       = 10
	hasKey       = 0x2000 // in the header of GRE
	inheritTOS   = 1
	noEncapLimit = 0x1 // in IPv6, leave out an option that nobody needs
	inheritClass = 0x2
	hopLimit     = 64
)

// The names that such tunnels have here.
var ours = regexp.MustCompile(`^(gre|ipip)[1-9][0-9]*$`)

// CreateCarrier implements Backend.
func (Kernel) CreateCarrier(name, kind string, c Carrier) error {
	over4 := c.Remote.Is4()
	driver := map[string]string{GRE: "ip6gre", IPIP: "ip6tnl"}[kind]
	if over4 {
		// This one carries IPv4 as well as IPv6, unlike that named ipip.
		driver = map[string]string{GRE: "gre", IPIP: "sit"}[kind]
	}
	if driver == "" {
		return fmt.Errorf("cannot create tunnels of kind %q", kind)
	}
	link, local, remote, ttl, tos, pmtu, flags := ipLink, ipLocal, ipRemote, ipTTL, ipTOS, ipPMTU, ipFlags
	if kind == GRE {
		link, local, remote, ttl, tos, pmtu, flags = greLink, greLocal, greRemote, greTTL, greTOS, grePMTU, greFlags
	}

	info := nl.NewRtAttr(unix.IFLA_LINKINFO, nil)
	info.AddRtAttr(nl.IFLA_INFO_KIND, nl.NonZeroTerminated(driver))
	data := info.AddRtAttr(nl.IFLA_INFO_DATA, nil)
	if c.Instance != "" {
		err := withLink(vrf.Device(c.Instance), func(l netlink.Link) error {
			data.AddRtAttr(link, nl.Uint32Attr(uint32(l.Attrs().Index)))
			return nil
		})
		if err != nil {
			return fmt.Errorf("routing instance %s: %w", c.Instance, err)
		}
	}
	if c.Local.IsValid() {
		data.AddRtAttr(local, c.Local.AsSlice())
	}
	data.AddRtAttr(remote, c.Remote.AsSlice())
	data.AddRtAttr(ttl, nl.Uint8Attr(hopLimit))
	if over4 {
		data.AddRtAttr(tos, nl.Uint8Attr(inheritTOS))
		data.AddRtAttr(pmtu, nl.Uint8Attr(1)) // never fragment on the way
	} else {
		data.AddRtAttr(flags, nl.Uint32Attr(noEncapLimit|inheritClass))
	}
	switch {
	case kind == IPIP:
		data.AddRtAttr(ipProtocol, nl.Uint8Attr(0)) // both
	case c.Key != 0:
		key := binary.BigEndian.AppendUint32(nil, c.Key)
		for _, a := range []int{greInFlags, greOutFlags} {
			data.AddRtAttr(a, binary.BigEndian.AppendUint16(nil, hasKey))
		}
		data.AddRtAttr(greInKey, key)
		data.AddRtAttr(greOutKey, key)
	}

	req := nl.NewNetlinkRequest(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK)
	req.AddData(nl.NewIfInfomsg(unix.AF_UNSPEC))
	req.AddData(nl.NewRtAttr(unix.IFLA_IFNAME, nl.ZeroTerminated(name)))
	req.AddData(info)
	_, err := req.Execute(unix.NETLINK_ROUTE, 0)
	if errors.Is(err, unix.EOPNOTSUPP) {
		return fmt.Errorf("the kernel has no support for this tunnel, module %s: %w", map[string]string{"gre": "ip_gre", "ip6gre": "ip6_gre", "ip6tnl": "ip6_tunnel", "sit": "sit"}[driver], err)
	}
	return err
}

// carrier returns the kind and the ends of a tunnel, or nothing if it is not
// one of these. The modules of the kernel bring devices along, such as gre0,
// that have no remote end.
func carrier(l netlink.Link, instance string) (string, *Carrier) {
	if !ours.MatchString(l.Attrs().Name) {
		return "", nil // of somebody else who shares the network with a container
	}
	c, kind := Carrier{Instance: instance}, ""
	if l.Attrs().ParentIndex != 0 && instance == "" {
		c.Instance = "?" // it is gone, so this tunnel has to be made again
	}
	var local, remote []byte
	switch t := l.(type) {
	case *netlink.Gretun:
		kind, local, remote, c.Key = GRE, t.Local, t.Remote, t.OKey
	case *netlink.Sittun:
		kind, local, remote = IPIP, t.Local, t.Remote
	case *netlink.Ip6tnl:
		kind, local, remote = IPIP, t.Local, t.Remote
	default:
		return "", nil
	}
	address := func(b []byte) netip.Addr {
		if a, ok := netip.AddrFromSlice(b); ok && !a.IsUnspecified() {
			return a.Unmap()
		}
		return netip.Addr{}
	}
	c.Local, c.Remote = address(local), address(remote)
	if !c.Remote.IsValid() {
		return "", nil
	}
	return kind, &c
}
