package telemetry

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/metrics"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/telemetry"
	"github.com/routedbits/axion/internal/testutil"
	"github.com/routedbits/axion/internal/vrf"
)

type fake struct {
	certificate string
	telemetry.Config
	addrs []string
}

func (f *fake) Configure(c telemetry.Config) { f.Config = c }
func (f *fake) UseCertificate(n string)      { f.certificate = n }
func (f *fake) Listen(a []string) error      { f.addrs = a; return nil }

// instances stands in for the feature that owns them.
var instances = &schema.Node{Name: "routing-instances", Help: "h", Kind: schema.List, Type: vrf.NameType}

func parse(t *testing.T, text string) *config.Node {
	t.Helper()
	return testutil.Config(t, append(slices.Concat(Feature{}.Schema(), system.Feature{}.Schema()), instances), text)
}

func TestApply(t *testing.T) {
	c := parse(t, `routing-instances { mgmt; logs; } telemetry {
  logging { buffer-size 128;
    syslog a { address logs.example.net; routing-instance default; }
    syslog b { address 2001:db8::1; transport tls; routing-instance logs; level error; source [ kernel bird ]; }
    loki c { url https://loki.example.net/loki/api/v1/push; tenant t; username u; password p; routing-instance mgmt; label site { value "FRA 1"; } } }
  metrics { remote-write d { url https://mimir.example.net/api/v1/push; bearer-token x; interval 30; routing-instance mgmt; } scrape { enable; listen-address 192.0.2.1; } } }`)
	testutil.WantErrors(t, Feature{}.Validate(c))
	f := &fake{}
	if err := (Feature{f, f}).Apply(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	all := telemetry.Selection{Level: logs.Info}
	want := telemetry.Config{
		Hostname: "axion", BufferSize: 128 << 10,
		Syslog: []telemetry.Syslog{
			{Name: "a", Address: "logs.example.net:514", Transport: "udp", Selection: all},
			{Name: "b", Address: "[2001:db8::1]:6514", Transport: "tls", Instance: "logs", Selection: telemetry.Selection{Level: logs.Error, Sources: []string{"kernel", "bird"}}},
		},
		Loki: []telemetry.Loki{{Name: "c", Endpoint: telemetry.Endpoint{URL: "https://loki.example.net/loki/api/v1/push", Tenant: "t", Username: "u", Password: "p", Instance: "mgmt"},
			Selection: all, Labels: []metrics.Label{{Name: "site", Value: "FRA 1"}}}},
		Prometheus: []telemetry.RemoteWrite{{Name: "d", Endpoint: telemetry.Endpoint{URL: "https://mimir.example.net/api/v1/push", BearerToken: "x", Instance: "mgmt"}, Interval: 30 * time.Second}},
	}
	if !reflect.DeepEqual(f.Config, want) || !slices.Equal(f.addrs, []string{"192.0.2.1:9100"}) {
		t.Errorf("got  %+v %v\nwant %+v", f.Config, f.addrs, want)
	}
	_ = (Feature{f, f}).Apply(context.Background(), parse(t, "telemetry { metrics { scrape { enable; port 1; } } }"))
	if !slices.Equal(f.addrs, []string{":1"}) || f.BufferSize != logs.DefaultSize {
		t.Errorf("defaults: %v, %d", f.addrs, f.BufferSize)
	}
	_ = (Feature{f, f}).Apply(context.Background(), parse(t, ""))
	if len(f.addrs) > 0 {
		t.Errorf("listens on %v without being asked to", f.addrs)
	}
}

func TestSecureDestinations(t *testing.T) {
	c := Translate(parse(t, `telemetry { logging { loki a { url https://x; certificate-authority lab; client-certificate r1; } syslog b { address x; transport tls; certificate-authority lab; client-certificate r1; } }
  metrics { remote-write c { url https://x; certificate-authority lab; client-certificate r1; } } }`))
	want := outbound.TLS{Authority: "lab", Certificate: "r1"}
	if c.Loki[0].TLS != want || c.Syslog[0].Secure != want || c.Prometheus[0].TLS != want {
		t.Errorf("%+v", c)
	}
}

// TestScrapeCertificate: one without names is good enough to be a client, but not for the
// metrics.
func TestScrapeCertificate(t *testing.T) {
	line := func(pem string) string { return `"` + strings.ReplaceAll(pem, "\n", `\n`) + `"` }
	for want, names := range map[string][]string{"": {"r1.example.net"}, "metrics scrape certificate a: the certificate has no subject alternative names": nil} {
		leaf, _, _, key := testutil.Certificate(t, time.Now().Add(time.Hour), names...)
		errs := Feature{}.Validate(parse(t, "system { certificate a { chain "+line(leaf)+"; private-key "+line(key)+"; } } telemetry { metrics { scrape { enable; certificate a; } } }"))
		if want == "" {
			testutil.WantErrors(t, errs)
		} else {
			testutil.WantErrors(t, errs, want)
		}
	}
}

func TestValidate(t *testing.T) {
	testutil.WantErrors(t, config.Validate(parse(t, `telemetry { logging { syslog a { address x; routing-instance typo; } } }`)), `"typo" is not defined`)
	testutil.WantErrors(t, Feature{}.Validate(parse(t, `telemetry { logging {
  loki a { url https://x; username u; }
  loki b { url https://x; username u; password p; bearer-token t; }
  loki c { url http://x; bearer-token t; } } metrics { remote-write d { url http://x; username u; password p; } } }`)),
		"loki a: username and password", "loki b: bearer-token and username", "loki c: credentials need https", "remote-write d: credentials need https")
	testutil.WantErrors(t, Feature{}.Validate(parse(t, `telemetry { logging {
  loki a { url http://x; certificate-authority lab; client-certificate r1; } syslog b { address x; transport tcp; certificate-authority lab; client-certificate r1; } } metrics { remote-write c { url http://x; certificate-authority lab; client-certificate r1; } } }`)),
		"syslog b: certificate-authority needs transport tls", "syslog b: client-certificate needs transport tls", "loki a: certificate-authority needs https", "loki a: client-certificate needs https",
		"remote-write c: certificate-authority needs https", "remote-write c: client-certificate needs https")
	testutil.WantErrors(t, config.Validate(parse(t, `telemetry { logging { loki a { url https://x; certificate-authority lab; client-certificate r1; } } }`)), `"lab" is not defined`, `"r1" is not defined`)
	for _, u := range []string{"ftp://x", "nonsense", "https://u:p@x"} {
		if _, err := checkURL(u); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
}
