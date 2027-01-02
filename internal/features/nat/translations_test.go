package nat

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"testing"

	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/test/fuzz"
)

// TestRealTranslations lets the kernel translate connections on the loopback.
func TestRealTranslations(t *testing.T) {
	testutil.RequireNamespace(t)
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft is not installed")
	}
	ctx, f := context.Background(), New(nft.Exec)
	table := nft.Table{Run: nft.Exec, Name: "inet axion_test"}
	if err := table.Load(ctx, `
	chain output {
		type nat hook output priority -100
		ip daddr 127.0.0.1 udp dport 4001 dnat ip to 127.0.0.2:4002
		ip6 daddr ::1 udp dport 4001 dnat ip6 to [::1]:4002
		ip daddr 127.0.0.1 tcp dport 4004 dnat ip to 127.0.0.2:4005
	}
	chain postrouting {
		type nat hook postrouting priority 100
		ip daddr 127.0.0.2 udp dport 4003 snat ip to 127.0.0.9
		ip daddr 127.0.0.2 tcp dport 4005 snat ip to 127.0.0.9
	}
`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := nft.Exec(ctx, "", "delete", "table", "inet", "axion_test"); err != nil {
			t.Error(err)
		}
	}()
	l, err := net.Listen("tcp", "127.0.0.2:4005")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	local := map[string]netip.AddrPort{}
	for _, x := range [][2]string{{"udp", "127.0.0.1:4001"}, {"udp", "[::1]:4001"}, {"udp", "127.0.0.2:4003"}, {"udp", "127.0.0.1:4009"}, {"tcp", "127.0.0.1:4004"}} {
		c, err := net.Dial(x[0], x[1])
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		local[x[1]] = netip.MustParseAddrPort(c.LocalAddr().String())
	}
	in, err := l.Accept() // now it is established
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()

	find := func(within string) map[string]Translation {
		t.Helper()
		var p netip.Prefix
		if within != "" {
			p = netip.MustParsePrefix(within)
		}
		l, more, err := f.Translations(p, 100)
		if err != nil || more {
			t.Fatalf("more %v, %v", more, err)
		}
		out := map[string]Translation{}
		for _, x := range l {
			if from, ours := local[x.Destination.String()]; ours && x.Source.String() == from.String() {
				out[x.Destination.String()] = x
			}
		}
		return out
	}
	text := func(e *End) string {
		if e == nil {
			return ""
		}
		return e.String()
	}
	all := find("")
	for to, want := range map[string]struct{ protocol, from, to, state string }{
		"127.0.0.1:4001": {"udp", "", "127.0.0.2:4002", "unanswered"},
		"[::1]:4001":     {"udp", "", "[::1]:4002", "unanswered"},
		"127.0.0.2:4003": {"udp", "127.0.0.9:", "", "unanswered"},
		"127.0.0.1:4004": {"tcp", "127.0.0.9:", "127.0.0.2:4005", "established"},
	} {
		if want.from != "" {
			want.from = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.9"), local[to].Port()).String()
		}
		x, ok := all[to]
		if !ok || x.Protocol != want.protocol || text(x.NewSource) != want.from || text(x.NewDestination) != want.to || x.State != want.state || x.Expires == 0 {
			t.Errorf("%s: %+v, new source %s, new destination %s", to, x, text(x.NewSource), text(x.NewDestination))
		}
	}
	if len(all) != 4 {
		t.Errorf("a connection without translation is in %v", all)
	}
	if l := find("127.0.0.9/32"); len(l) != 2 {
		t.Errorf("with 127.0.0.9: %v", l)
	}
	if l := find("::/0"); len(l) != 1 {
		t.Errorf("with IPv6: %v", l)
	}
	if l, more, err := f.Translations(netip.Prefix{}, 2); len(l) != 2 || !more || err != nil {
		t.Errorf("limited: %v, more %v, %v", l, more, err)
	}
}

func TestBrokenConnections(t *testing.T) {
	for _, msg := range []string{"", "\x02\x00\x00\x00", "\x02\x00\x00\x00\xff\x00\x01\x00"} {
		if x, _, err := parseConnection([]byte(msg)); err == nil {
			t.Errorf("%q: %+v", msg, x)
		}
	}
}

func FuzzConnection(f *testing.F) {
	f.Add([]byte("\x02\x00\x00\x00\x08\x00\x03\x00\x00\x00\x00\x10"))
	f.Fuzz(func(t *testing.T, msg []byte) {
		fuzz.Limit(t)
		if x, _, err := parseConnection(msg); err == nil && (!x.Source.Address.IsValid() || !x.Destination.Address.IsValid()) {
			t.Fatalf("%+v", x)
		}
	})
}
