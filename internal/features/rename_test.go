package features

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/firewall"
	"github.com/routedbits/axion/internal/features/nat"
	"github.com/routedbits/axion/internal/schema"
)

const transferConfig = `set interfaces eth0 family inet address 192.0.2.1/24
set interfaces eth0 unit 100 vlan-id 100
set interfaces eth0 unit 100 family inet6 address fe80::1/64
set interfaces eth1 family inet address 198.51.100.1/24
set policy-options prefix-list NETS prefix 10.0.0.0/8
set policy-options variable all value 7
set policy-options policy-statement IN parameter pref default 100
set policy-options policy-statement IN term a from prefix-list NETS
set policy-options policy-statement IN term a then accept
set policy-options policy-statement IN term b then reject
set policy-options policy-statement IN term c then reject
set policy-options policy-statement IN-2 term a then accept
set routing-options router-id 1.1.1.1
set routing-options autonomous-system 65000
set protocols bgp group UP type external
set protocols bgp group UP peer-as 65001
set protocols bgp group UP import IN(pref=200)
set protocols bgp group UP import IN-2
set protocols bgp group UP neighbor 192.0.2.2 authentication-key s3cret
set protocols bgp group UP neighbor 192.0.2.3 import IN
set protocols bgp group UP neighbor fe80::2%eth0.100
set protocols bgp group DOWN type external
set protocols bgp group DOWN peer-as 65002
set routing-instances red interface eth1
set routing-instances red protocols bgp group R type external
set routing-instances red protocols bgp group R peer-as 65003
set routing-instances red protocols bgp group R import IN
set routing-instances blue import-from red policy IN
set system management-instance red
set firewall clamp-mss [ eth0 eth0.100 eth1 eth8 ]
set firewall filter F term web from interface eth0.100
set firewall filter F term web then accept
set firewall filter F term last then discard
set protocols lldp interface all
set protocols lldp interface eth0 disable
set telemetry sflow collector a address 192.0.2.50
set telemetry sflow interface eth0.100 sample-rate 10
`

// TestRenameAndCopy uses the schema of all features, as each may refer to others.
func TestRenameAndCopy(t *testing.T) {
	var nodes []*schema.Node
	all := All(Backends{}, firewall.New(nil), nat.New(nil))
	for _, f := range all {
		nodes = append(nodes, f.Schema()...)
	}
	root, err := schema.Merge(nodes)
	if err != nil {
		t.Fatal(err)
	}
	c := config.New(root)
	if err := c.ParseSet(transferConfig); err != nil {
		t.Fatal(err)
	}
	text := func() string { return config.SetCommands(c, config.Options{}) }
	do := func(command string) ([]string, error) {
		words := strings.Fields(command)
		i := slices.Index(words, "=>")
		if words[0] == "copy" {
			return nil, c.Copy(words[1:i], words[i+1:])
		}
		return c.Rename(words[1:i], words[i+1:])
	}
	for _, x := range []struct {
		command    string
		references string
		has, lacks []string
	}{
		{"rename policy-options policy-statement IN => policy-options policy-statement IMPORT",
			"protocols bgp group UP import|protocols bgp group UP neighbor 192.0.2.3 import|routing-instances red protocols bgp group R import|routing-instances blue import-from red policy",
			[]string{"group UP import IMPORT(pref=200)", "group UP import IN-2", "policy-statement IMPORT term c", "policy-statement IN-2 term a"}, []string{"IN"}},
		{"copy policy-options policy-statement IMPORT => policy-options policy-statement OTHER", "",
			[]string{"policy-statement OTHER parameter pref default 100", "red policy IMPORT"}, []string{"import OTHER"}},
		{"rename policy-options prefix-list NETS => policy-options prefix-list OURS",
			"policy-options policy-statement IMPORT term a from prefix-list|policy-options policy-statement OTHER term a from prefix-list", nil, []string{"NETS"}},
		{"copy protocols bgp group UP neighbor 192.0.2.2 => protocols bgp group UP neighbor 2001:DB8::9", "",
			[]string{"group UP neighbor 192.0.2.2 authentication-key s3cret", "group UP neighbor 2001:db8::9 authentication-key s3cret"}, nil},
		{"rename protocols bgp group UP neighbor 192.0.2.2 => protocols bgp group DOWN neighbor 192.0.2.7", "",
			[]string{"group DOWN neighbor 192.0.2.7 authentication-key s3cret"}, []string{"neighbor 192.0.2.2"}},
		{"copy protocols bgp group DOWN => routing-instances blue protocols bgp group DOWN", "",
			[]string{"routing-instances blue protocols bgp group DOWN neighbor 192.0.2.7 authentication-key s3cret", "set protocols bgp group DOWN neighbor 192.0.2.7"}, nil},
		// Names that are only a part of a value, or of another name.
		{"rename interfaces eth0 => interfaces eth5", "protocols bgp group UP neighbor fe80::2%eth5.100|protocols lldp interface eth5|telemetry sflow interface eth5.100|firewall clamp-mss|firewall filter F term web from interface",
			[]string{"clamp-mss eth5\n", "clamp-mss eth5.100", "interfaces eth5 unit 100 vlan-id 100"}, []string{"eth0", "eth0.100"}},
		{"rename interfaces eth5 unit 100 => interfaces eth1 unit 200", "protocols bgp group UP neighbor fe80::2%eth1.200|telemetry sflow interface eth1.200|firewall clamp-mss|firewall filter F term web from interface",
			[]string{"clamp-mss eth1.200", "interfaces eth1 unit 200 vlan-id 100"}, []string{"interfaces eth5 unit"}},
		{"rename routing-instances red => routing-instances green", "system management-instance|routing-instances blue import-from green",
			[]string{"management-instance green", "blue import-from green policy IMPORT", "routing-instances green interface eth1"}, []string{"red"}},
		// eth8 is not there, but already mentioned.
		{"rename interfaces eth5 => interfaces eth8", "firewall clamp-mss|protocols lldp interface eth8", nil, []string{"eth5"}},
		{"rename interfaces eth1 => interfaces eth7", "protocols bgp group UP neighbor fe80::2%eth7.200|telemetry sflow interface eth7.200|routing-instances green interface|firewall clamp-mss|firewall filter F term web from interface", nil, []string{"eth1"}},
	} {
		got, err := do(x.command)
		want := strings.FieldsFunc(x.references, func(r rune) bool { return r == '|' })
		slices.Sort(got)
		slices.Sort(want)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("%s: %v\ngot  %q\nwant %q", x.command, err, got, want)
		}
		out := text()
		for _, h := range x.has {
			if !strings.Contains(out, h) {
				t.Errorf("%s: no %q in\n%s", x.command, h, out)
			}
		}
		words := strings.FieldsFunc(out, func(r rune) bool { return strings.ContainsRune(" \n[]", r) })
		for _, l := range x.lacks {
			if !strings.Contains(l, " ") && slices.Contains(words, l) || strings.Contains(l, " ") && strings.Contains(out, l+" ") {
				t.Errorf("%s: still has %q:\n%s", x.command, l, out)
			}
		}
		if n := strings.Count(out, "clamp-mss eth8\n"); n != 1 {
			t.Errorf("%s: clamp-mss eth8 %d times", x.command, n)
		}
		errs := config.Validate(c)
		for _, f := range all {
			errs = append(errs, f.Validate(c)...)
		}
		if len(errs) > 0 {
			t.Errorf("%s: not valid any more: %v", x.command, errors.Join(errs...))
		}
	}
	whole := c
	for command, want := range map[string]string{
		"rename interfaces eth8 => interfaces dum0":                                                                           "protocols lldp interface: \"dum0\" is not a valid",
		"copy interfaces eth8 => interfaces dum0":                                                                             "", // fits
		"copy interfaces eth7 => interfaces eth7 unit 200":                                                                    "inside of",
		"rename protocols bgp group UP => policy-options policy-statement UP":                                                 "a group cannot become a policy-statement",
		"copy protocols bgp group UP neighbor 192.0.2.3 => protocols bgp group TYPO neighbor 192.0.2.9":                       "group TYPO: statement not found",
		"copy protocols bgp group UP neighbor 192.0.2.3 => routing-instances typo protocols bgp group UP neighbor 192.0.2.3":  "routing-instances typo: statement not found",
		"rename policy-options policy-statement IMPORT parameter pref => policy-options policy-statement IMPORT parameter lp": "cannot be renamed",
		"rename policy-options variable all => policy-options variable any":                                                   "cannot be renamed",
		"rename protocols bgp => protocols bgp":                                                                               "only what has a name",
		"copy system management-instance green => system management-instance blue":                                            "only what has a name",
	} {
		c = whole.Clone() // an error may leave it half changed
		if _, err := do(command); want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v, want %q", command, err, want)
		}
	}
}
