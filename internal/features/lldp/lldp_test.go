package lldp

import (
	"fmt"
	"testing"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/lldp"
	"github.com/routedbits/axion/internal/testutil"
)

func conf(t *testing.T, text string) *config.Node {
	t.Helper()
	return testutil.Config(t, append(Feature{}.Schema(), interfaces.Feature{}.Schema()...), "interfaces { eth0 { description internal; } eth1 { description uplink; } }\n"+text)
}

func TestApply(t *testing.T) {
	apply := func(text string) (o lldp.Options) {
		t.Helper()
		if err := (Feature{Configure: func(x lldp.Options) { o = x }}).Apply(t.Context(), conf(t, text)); err != nil {
			t.Fatal(err)
		}
		return o
	}
	if o := apply(""); o.Ports != nil || o.Others != nil {
		t.Errorf("not configured: %+v", o)
	}
	o := apply("protocols { lldp { interface all; interface eth0 { receive-only; } interface eth2 { disable; } } }")
	if o.Others == nil || !o.Others.Send || fmt.Sprint(o.Ports) != "map[eth0:{false }]" || fmt.Sprint(o.Off) != "[eth2]" || !o.Hostname || o.Version || o.Descriptions["eth1"] != "" || len(o.Addresses) != 0 {
		t.Errorf("%+v", o)
	}
	o = apply("protocols { lldp { interface all { receive-only; } interface eth0; send [ port-description software-version ]; management-address [ 192.0.2.1 2001:db8::1 ]; } }")
	if o.Others.Send || fmt.Sprint(o.Ports) != "map[eth0:{true internal}]" || o.Hostname || !o.Version || o.Descriptions["eth1"] != "uplink" || len(o.Addresses) != 2 {
		t.Errorf("%+v", o)
	}
	if o = apply("protocols { lldp { interface eth0; send none; } }"); o.Hostname || o.Version || o.Others != nil {
		t.Errorf("%+v", o)
	}
}

func TestValidate(t *testing.T) {
	for text, want := range map[string][]string{
		"":                                       nil,
		"protocols { lldp { interface eth0; } }": nil,
		"protocols { lldp { send none; } }":      {"needs at least one interface"},
		"protocols { lldp { interface eth0 { disable; receive-only; } send [ none host-name ]; management-address [ ::1 ]; } }": {"exclude each other", "none excludes", "cannot be the address"},
		"protocols { lldp { interface all; management-address [ 192.0.2.1 192.0.2.2 192.0.2.3 192.0.2.4 192.0.2.5 ]; } }":       {"at most 4"},
	} {
		testutil.WantErrors(t, Feature{}.Validate(conf(t, text)), want...)
	}
}
