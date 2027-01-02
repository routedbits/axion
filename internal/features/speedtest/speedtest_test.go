package speedtest

import (
	"slices"
	"testing"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/speedtest"
	"github.com/routedbits/axion/internal/testutil"
)

func TestFeature(t *testing.T) {
	parse := func(statements, more string) *config.Node {
		t.Helper()
		return testutil.Config(t, slices.Concat(Feature{}.Schema(), (system.Feature{}).Schema(), (interfaces.Feature{}).Schema()),
			"system { services { speed-test { "+statements+" } } } "+more)
	}
	c := parse("allow [ 192.0.2.0/24 2001:db8::/32 ]; bitrate-limit 1g;", "")
	var got *speedtest.ServerOptions
	protected := true
	f := Feature{Configure: func(o *speedtest.ServerOptions) { got = o }, Protected: func(*speedtest.ServerOptions) bool { return protected }}
	if err := f.Apply(t.Context(), c); err != nil || *got != (speedtest.ServerOptions{Port: 5201, MaxDuration: 60, Bitrate: 1e9}) || len(Allowed(c)) != 2 {
		t.Errorf("%+v, %v", got, err)
	}
	protected = false
	if err := f.Apply(t.Context(), c); err == nil || got != nil {
		t.Errorf("without firewall rules: %+v, %v", got, err)
	}
	testutil.WantErrors(t, f.Validate(c))
	testutil.WantErrors(t, f.Validate(parse("allow 192.0.2.0/24; port 3784;", "")), "uses port 3784")
	testutil.WantErrors(t, f.Validate(parse("allow 192.0.2.0/24; port 4789;", "interfaces { vxlan1 { vxlan { vni 1; remote-address 192.0.2.1; } } }")), "uses port 4789")
	testutil.WantErrors(t, f.Validate(parse("allow 192.0.2.0/24; port 1701;", "interfaces { l2tp1 { l2tp { encapsulation udp; remote-address 192.0.2.1; tunnel-id 1; remote-tunnel-id 2; session-id 3; remote-session-id 4; } } }")), "uses port 1701")
	testutil.WantErrors(t, f.Validate(parse("port 5202;", "")), "allow is missing")
	testutil.WantErrors(t, f.Validate(parse("allow 192.0.2.0/24; port 2200;", "system { services { ssh { enable; port 2200; } } }")), "uses port 2200")
	testutil.WantErrors(t, f.Validate(parse("allow 192.0.2.0/24; port 5202;", "interfaces { wg0 { wireguard { listen-port 5202; } } }")), "uses port 5202")
	if err := f.Apply(t.Context(), testutil.Config(t, Feature{}.Schema(), "")); err != nil || got != nil {
		t.Errorf("without the statement: %+v, %v", got, err)
	}
}
