package bird

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/routedbits/axion/internal/vrf"
)

// Cache is the state of the connection to an RPKI cache. BIRD knows all but the
// amount of data only while it tries to connect.
type Cache struct {
	Address  string `json:"address,omitempty"`
	Port     int    `json:"port,omitempty"`
	Instance string `json:"instance,omitempty"`
	Version  string `json:"version,omitempty"`    // of the RTR protocol
	Session  string `json:"session_id,omitempty"` // chosen by the cache
	Serial   string `json:"serial,omitempty"`     // of its data
	// Updated is the time since the data was last confirmed. This and what
	// follows is in seconds.
	Updated *int `json:"updated_seconds,omitempty"`
	// Refresh, Retry and Expire tell when the timers run out that are active.
	Refresh         *int   `json:"refresh_seconds,omitempty"`
	RefreshInterval int    `json:"refresh_interval_seconds,omitempty"`
	Retry           *int   `json:"retry_seconds,omitempty"`
	RetryInterval   int    `json:"retry_interval_seconds,omitempty"`
	Expire          *int   `json:"expire_seconds,omitempty"`
	ExpireInterval  int    `json:"expire_interval_seconds,omitempty"`
	IPv4            uint64 `json:"ipv4_prefixes"`
	IPv6            uint64 `json:"ipv6_prefixes"`

	table string // that the lines being read are about
}

// parse takes over a line of "show protocols all".
func (c *Cache) parse(key, val string) {
	if val == "---" {
		return
	}
	// Such as "3597.000/3600".
	timer := func() (left *int, interval int) {
		l, of, _ := strings.Cut(val, "/")
		if s, err := strconv.ParseFloat(l, 64); err == nil {
			n := int(s)
			left = &n
		}
		interval, _ = strconv.Atoi(of)
		return left, interval
	}
	switch key {
	case "Cache server":
		c.Address, c.Port = val, 323
	case "Cache port": // missing if it is the usual one
		c.Port, _ = strconv.Atoi(val)
	case "VRF":
		c.Instance = vrf.FromDevice(val)
	case "Protocol version":
		c.Version = val
	case "Session ID":
		c.Session = val
	case "Serial number":
		c.Serial = val
	case "Last update": // before 2.999 s
		if f := strings.Fields(val); len(f) == 3 {
			if s, err := strconv.ParseFloat(f[1], 64); err == nil {
				n := int(s)
				c.Updated = &n
			}
		}
	case "Refresh timer":
		c.Refresh, c.RefreshInterval = timer()
	case "Retry timer":
		c.Retry, c.RetryInterval = timer()
	case "Expire timer":
		c.Expire, c.ExpireInterval = timer()
	case "Table":
		c.table = val
	case "Routes": // 3 imported, 0 exported, 3 preferred
		n, _ := strconv.ParseUint(strings.Fields(val + " ")[0], 10, 64)
		switch c.table {
		case originTable(true):
			c.IPv4 = n
		case originTable(false):
			c.IPv6 = n
		}
	}
}

// originTable is the name of the table of validated origins.
func originTable(v4 bool) string {
	if v4 {
		return "rpki4"
	}
	return "rpki6"
}

// Origin permits an AS to announce a prefix (validated ROA payload).
type Origin struct {
	Prefix string `json:"prefix"`
	// MaxLength is that of the longest part of the prefix that may be announced.
	MaxLength int    `json:"max_length"`
	AS        uint32 `json:"as"` // 0 if nobody may
	// Servers are the names of the caches that say so.
	Servers []string `json:"servers"`
}

// OriginQuery selects origins.
type OriginQuery struct {
	// For limits the result to what decides about an address or prefix: entries
	// for itself and for larger networks around it.
	For string
	// AS limits it to one AS, which may be 0.
	AS *uint32
	// Server limits it to the data of one cache.
	Server string
	// Limit is the maximum number of origins returned.
	Limit int
}

var originLine = regexp.MustCompile(`^(\S*)\s+(?:AS(\d+)\s+)?\[(\S+) `)

// Origins lists validated origins. more tells whether there were more than
// q.Limit.
func (d Daemon) Origins(ctx context.Context, q OriginQuery) (origins []*Origin, more bool, err error) {
	origins = []*Origin{}
	families := []bool{true, false}
	var conditions []string
	if q.For != "" {
		p, err := netip.ParsePrefix(q.For)
		if a, errA := netip.ParseAddr(q.For); errA == nil && a.Zone() == "" {
			p, err = a.Prefix(a.BitLen())
		}
		if err != nil {
			return nil, false, fmt.Errorf("%w: %q is not an address or prefix", ErrQuery, q.For)
		}
		families = []bool{p.Addr().Is4()}
		conditions = append(conditions, fmt.Sprintf("net ~ [%s{0,%d}]", p.Masked(), p.Bits()))
	}
	if q.AS != nil {
		conditions = append(conditions, fmt.Sprintf("net.asn = %d", *q.AS))
	}
	connections, err := d.Connections(ctx)
	if err != nil {
		return nil, false, err
	}
	names := map[string]string{} // by protocol
	from := ""
	for _, c := range connections {
		if c.Kind == RPKI {
			names[c.protocol] = c.Name
			if c.Name == q.Server {
				from = " protocol " + c.protocol
			}
		}
	}
	if q.Server != "" && from == "" {
		return nil, false, fmt.Errorf("%w: there is no RPKI server %s", ErrQuery, q.Server)
	}
	if len(names) == 0 {
		return origins, false, nil // nor are there tables
	}
	where := ""
	if len(conditions) > 0 {
		where = " where " + strings.Join(conditions, " && ")
	}
	for _, v4 := range families {
		var cur *Origin
		err := d.command(ctx, "show route table "+originTable(v4)+from+where, func(l line) bool {
			m := originLine.FindStringSubmatch(l.text)
			if m == nil {
				return true
			}
			if m[1] != "" { // else it is the same from another cache
				if q.Limit > 0 && len(origins) == q.Limit {
					more = true
					return false
				}
				// 192.0.2.0/24-25; the part after the dash is always there.
				prefix, longest, _ := strings.Cut(m[1], "-")
				cur = &Origin{Prefix: prefix}
				cur.MaxLength, _ = strconv.Atoi(longest)
				as, _ := strconv.ParseUint(m[2], 10, 32)
				cur.AS = uint32(as)
				origins = append(origins, cur)
			}
			if name := names[m[3]]; cur != nil && name != "" && !slices.Contains(cur.Servers, name) {
				cur.Servers = append(cur.Servers, name)
			}
			return true
		})
		if err != nil || more {
			return origins, more, err
		}
	}
	return origins, false, nil
}

// ClearCache connects to an RPKI cache anew and drops what it has sent.
func (d Daemon) ClearCache(ctx context.Context, server string) error {
	l, err := d.Connections(ctx)
	if err != nil {
		return err
	}
	for _, c := range l {
		if c.Kind != RPKI || c.Name != server {
			continue
		}
		if c.RPKI.Address == "" {
			return fmt.Errorf("%w: RPKI server %s is disabled, stopped because of insufficient memory, or its name was not found in DNS yet", ErrQuery, server)
		}
		return d.clear(ctx, c.protocol, false)
	}
	return fmt.Errorf("%w: there is no RPKI server %s", ErrQuery, server)
}
