package features

import (
	"testing"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/firewall"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/nat"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/testutil"
)

// TestMembers: packets of a member arrive on its bundle. Whatever else refers to the
// member would silently do nothing, whichever feature it is.
func TestMembers(t *testing.T) {
	var nodes []*schema.Node
	for _, f := range All(Backends{}, firewall.New(nil), nat.New(nil)) {
		nodes = append(nodes, f.Schema()...)
	}
	root, err := schema.Merge(nodes)
	if err != nil {
		t.Fatal(err)
	}
	for statement, want := range map[string]string{
		"firewall source-check interface eth1 inet strict":           "firewall source-check interface eth1: eth1 is a member of bond0",
		"firewall filter F term a from interface eth1":               "firewall filter F term a from interface eth1: eth1 is a member of bond0",
		"firewall clamp-mss [ bond0 eth1 ]":                          "firewall clamp-mss eth1: eth1 is a member of bond0",
		"protocols bgp group G neighbor fe80::2%eth1 peer-as 65001":  "protocols bgp group G neighbor fe80::2%eth1: eth1 is a member of bond0",
		"routing-instances red interface eth1":                       "routing-instances red interface eth1: eth1 is a member of bond0",
		"firewall clamp-mss [ bridge1 eth2.100 ]":                    "firewall clamp-mss eth2.100: eth2.100 is a member of bridge1",
		"routing-instances red interface eth2.100":                   "routing-instances red interface eth2.100: eth2.100 is a member of bridge1",
		"firewall clamp-mss eth2":                                    "",
		"protocols lldp interface eth1":                              "",
		"protocols bgp group G neighbor fe80::2%bond0 peer-as 65001": "",
	} {
		t.Run(statement, func(t *testing.T) {
			c := config.New(root)
			if err := c.ParseSet("set interfaces bond0 bundle member eth1\nset interfaces eth1 description x\nset interfaces bridge1 bridge member eth2.100\nset interfaces eth2 unit 100 vlan-id 100\nset " + statement); err != nil {
				t.Fatal(err)
			}
			var wants []string
			if want != "" {
				wants = []string{want}
			}
			testutil.WantErrors(t, interfaces.Feature{}.Validate(c), wants...)
		})
	}
}
