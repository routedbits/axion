package bird

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

type origin struct {
	prefix string
	max    byte
	as     uint32
}

// cache is an RPKI cache that speaks RTR (RFC 8210) and always sends all it has.
func cache(t *testing.T, origins []origin) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				for {
					head := make([]byte, 8)
					if _, err := io.ReadFull(c, head); err != nil {
						return
					}
					if n := binary.BigEndian.Uint32(head[4:]); n > 8 {
						_, _ = io.CopyN(io.Discard, c, int64(n-8))
					}
					pdu := func(kind byte, body ...byte) {
						b := []byte{head[0], kind, 0, 7, 0, 0, 0, byte(8 + len(body))}
						if kind == 4 || kind == 6 {
							b[3] = 0
						}
						_, _ = c.Write(append(b, body...))
					}
					pdu(3)
					for _, o := range origins {
						p := netip.MustParsePrefix(o.prefix)
						kind := byte(4)
						if p.Addr().Is6() {
							kind = 6
						}
						b := append([]byte{1, byte(p.Bits()), o.max, 0}, p.Addr().AsSlice()...)
						pdu(kind, binary.BigEndian.AppendUint32(b, o.as)...)
					}
					end := []byte{0, 0, 0, 42}
					if head[0] > 0 {
						end = append(end, 0, 0, 14, 16, 0, 0, 2, 88, 0, 0, 28, 32) // 3600, 600, 7200
					}
					pdu(7, end...)
				}
			}()
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String())
}

// TestRealOrigins asks a real BIRD what two caches told it.
func TestRealOrigins(t *testing.T) {
	if _, err := exec.LookPath("bird"); err != nil {
		t.Skip("needs BIRD (make test)")
	}
	a := cache(t, []origin{{"192.0.2.0/24", 24, 65001}, {"192.0.2.0/24", 25, 65002}, {"192.0.0.0/16", 20, 65003}, {"10.0.0.0/8", 8, 0}, {"2001:db8::/32", 48, 65001}})
	b := cache(t, []origin{{"192.0.2.0/24", 24, 65001}, {"198.51.100.0/24", 24, 65001}})
	d := start(t, fmt.Sprintf(`router id 1.1.1.1; roa4 table rpki4; roa6 table rpki6; protocol device {}
protocol rpki rpki_a { description "a"; vrf default; roa4 { table rpki4; }; roa6 { table rpki6; }; remote 127.0.0.1 port %d; }
protocol rpki rpki_b { description "b"; roa4 { table rpki4; }; roa6 { table rpki6; }; remote 127.0.0.1 port %d; }
protocol rpki rpki_c { description "c"; roa4 { table rpki4; }; remote 127.0.0.1 port 1; retry 5; }
protocol rpki rpki_d { disabled; description "d"; roa4 { table rpki4; }; remote "x.example.net" port 1; }`, a.Port(), b.Port()))
	ctx := context.Background()
	state := map[string]*Connection{}
	for i := 0; i < 100; i++ {
		l, _ := d.Connections(ctx)
		for _, c := range l {
			state[c.Name] = c
		}
		if len(state) == 4 && state["a"].RPKI.IPv4 == 4 && state["a"].RPKI.IPv6 == 1 && state["b"].RPKI.IPv4 == 2 && state["c"].RPKI.Retry != nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(state) != 4 {
		t.Fatalf("connections %v", state)
	}
	x := state["a"].RPKI
	if !state["a"].Up || x.Address != "127.0.0.1" || x.Port != int(a.Port()) || x.Instance != "" || x.Session != "7" || x.Serial != "42" || x.Version == "" ||
		x.IPv4 != 4 || x.IPv6 != 1 || x.Updated == nil || x.Refresh == nil || x.RefreshInterval != 3600 || x.Expire == nil || x.ExpireInterval != 7200 || x.Retry != nil {
		t.Errorf("cache a: %+v", x)
	}
	if x := state["c"].RPKI; state["c"].Up || x.Retry == nil || x.RetryInterval != 5 || x.Session != "" || x.Updated != nil {
		t.Errorf("cache that does not answer: %+v", x)
	}
	if x := state["d"].RPKI; state["d"].Up || x.Address != "" {
		t.Errorf("cache without address: %+v", x)
	}

	as := func(n uint32) *uint32 { return &n }
	for _, c := range []struct {
		q    OriginQuery
		want string
		more bool
	}{
		{OriginQuery{}, "10.0.0.0/8-8 AS0 [a], 192.0.0.0/16-20 AS65003 [a], 192.0.2.0/24-24 AS65001 [a b], 192.0.2.0/24-25 AS65002 [a], 198.51.100.0/24-24 AS65001 [b], 2001:db8::/32-48 AS65001 [a]", false},
		{OriginQuery{For: "192.0.2.0/24"}, "192.0.0.0/16-20 AS65003 [a], 192.0.2.0/24-24 AS65001 [a b], 192.0.2.0/24-25 AS65002 [a]", false},
		{OriginQuery{For: "192.0.0.0/20"}, "192.0.0.0/16-20 AS65003 [a]", false},
		{OriginQuery{For: "192.0.2.1", AS: as(65001)}, "192.0.2.0/24-24 AS65001 [a b]", false},
		{OriginQuery{For: "2001:db8:1::1"}, "2001:db8::/32-48 AS65001 [a]", false},
		{OriginQuery{AS: as(0)}, "10.0.0.0/8-8 AS0 [a]", false},
		{OriginQuery{Server: "b"}, "192.0.2.0/24-24 AS65001 [b], 198.51.100.0/24-24 AS65001 [b]", false},
		{OriginQuery{Server: "c"}, "", false},
		{OriginQuery{AS: as(65001), Server: "a", Limit: 1}, "192.0.2.0/24-24 AS65001 [a]", true},
	} {
		l, more, err := d.Origins(ctx, c.q)
		var got []string
		for _, o := range l {
			slices.Sort(o.Servers)
			got = append(got, fmt.Sprintf("%s-%d AS%d %v", o.Prefix, o.MaxLength, o.AS, o.Servers))
		}
		slices.Sort(got)
		if s := strings.Join(got, ", "); err != nil || s != c.want || more != c.more {
			t.Errorf("%+v: %s, more %v, %v", c.q, s, more, err)
		}
	}
	for _, q := range []OriginQuery{{For: "nonsense"}, {For: "fe80::1%eth0"}, {Server: "nobody"}} {
		if _, _, err := d.Origins(ctx, q); !errors.Is(err, ErrQuery) {
			t.Errorf("%+v: %v", q, err)
		}
	}

	if err := d.Configure(ctx, "router id 1.1.1.1; protocol device {}"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if l, _ := d.Connections(ctx); len(l) == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if l, more, err := d.Origins(ctx, OriginQuery{}); err != nil || len(l) != 0 || more {
		t.Errorf("without servers: %v %v %v", l, more, err)
	}
}
