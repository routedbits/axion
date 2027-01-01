// Package qos shares what an interface may send among classes with rates of their own.
package qos

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/firewall"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/schema"
)

// Net is the part of the kernel that has the queues.
type Net interface {
	Links() ([]netif.Link, error)
	SetShaping(name string, rate uint64) error
	SetClasses(name string, rate uint64, classes []netif.QueueClass) (index int, err error)
}

// Feature implements engine.Feature.
type Feature struct {
	net   Net
	run   nft.Run
	names func(map[string][]string)
	// named are the classes of each interface, as far as this is known.
	named map[string][]string
	// active is what nft has loaded, nil if this is not known.
	active *string
}

// New returns the feature. It tells names how the classes of each interface are called, in
// their order.
func New(n Net, run nft.Run, names func(map[string][]string)) *Feature {
	return &Feature{net: n, run: run, names: names}
}

const (
	// control is for what keeps the router and its sessions alive, and only for what it sends
	// itself. Strangers must not be able to fill it.
	control = "control"
	// others is for what belongs to no class, if the configuration has none for it.
	others = "other"

	maxClasses = 8
	// Parts of the shaping-rate in percent. Each class needs a rate, also if none is
	// guaranteed.
	controlPart, controlMost, leastPart, guaranteedMost = 5, 25, 1, 85
)

var priorities = map[string]uint32{"high": 1, "normal": 2, "low": 3}

// Name implements engine.Feature.
func (*Feature) Name() string { return "qos" }

// Schema implements engine.Feature.
func (*Feature) Schema() []*schema.Node {
	return []*schema.Node{schema.NewContainer("class-of-service", "Who goes first when an interface has more to send than it may",
		schema.NewList("interface", "Interface with a shaping-rate that classes share. The limits are for IPv4, IPv6 and all routing instances", interfaces.NameType,
			schema.NewList("class", "Traffic with a rate of its own", schema.Name,
				schema.NewLeafList("dscp", "Marks of the packets in this class. One class can have none, it is for everything else", firewall.DSCP),
				schema.NewLeaf("guaranteed-rate", "What it gets whenever it needs it, also on a full line", schema.Bandwidth),
				schema.NewLeaf("maximum-rate", "What it never exceeds, even if the line is free", schema.Bandwidth),
				schema.NewLeaf("priority", "Who gets first what others leave over. Default: normal", schema.Enum("high", "normal", "low")))))}
}

// Validate implements engine.Feature.
func (*Feature) Validate(c *config.Node) []error {
	var errs []error
	for _, i := range c.Get("class-of-service").Entries("interface") {
		fail := func(format string, a ...any) {
			errs = append(errs, fmt.Errorf("class-of-service interface %s: "+format, append([]any{i.Key}, a...)...))
		}
		at := interfaces.Find(c, i.Key)
		total := bits(at, "shaping-rate")
		switch {
		case at == nil:
			fail("the interface is not configured")
			continue
		case total == 0:
			fail("needs a shaping-rate, the classes share it")
			continue
		}
		classes := i.Entries("class")
		if len(classes) == 0 {
			fail("needs at least one class")
		}
		if len(classes) > maxClasses {
			fail("at most %d classes", maxClasses)
		}
		var sum uint64
		rest, owner := "", map[string]string{}
		for _, x := range classes {
			guaranteed, most := bits(x, "guaranteed-rate"), bits(x, "maximum-rate")
			sum += guaranteed
			marks := x.Strs("dscp")
			switch {
			case x.Key == control:
				fail("class %s: this name is reserved for routing protocols", x.Key)
			case x.Key == others && len(marks) > 0:
				fail("class %s is for everything else and cannot have a dscp", x.Key)
			case len(marks) == 0 && rest != "":
				fail("class %s and class %s have no dscp, only one can be for everything else", rest, x.Key)
			case len(marks) == 0:
				rest = x.Key
			}
			for _, d := range marks {
				if owner[d] != "" {
					fail("dscp %s is in class %s and class %s", d, owner[d], x.Key)
				}
				owner[d] = x.Key
			}
			if most > 0 && most < guaranteed {
				fail("class %s: the maximum-rate is below the guaranteed-rate", x.Key)
			}
			if most > total {
				fail("class %s: the maximum-rate is above the shaping-rate of the interface", x.Key)
			}
		}
		if sum > total/100*guaranteedMost {
			fail("the guaranteed rates are more than %d %% of the shaping-rate. Routing protocols and other traffic need the rest", guaranteedMost)
		} else if sum = 0; len(classes) > 0 {
			for _, x := range classesOf(i, total) {
				sum += x.Guaranteed
			}
			if sum > total {
				fail("the shaping-rate is too low for these classes, each needs at least 8 kbit/s")
			}
		}
	}
	return errs
}

func bits(n *config.Node, leaf string) uint64 {
	v, _ := schema.BitsPerSecond(n.Str(leaf)) // the schema has checked it
	return v
}

// class is one with the marks of its packets.
type class struct {
	netif.QueueClass
	marks []string
}

// classesOf lists those of an interface, the one for everything else comes last.
func classesOf(i *config.Node, total uint64) []class {
	least := max(total/100*leastPart, 8000)
	out := []class{{netif.QueueClass{Name: control, Guaranteed: max(total/100*controlPart, 8000), Maximum: max(total/100*controlMost, 8000)}, nil}}
	rest := class{QueueClass: netif.QueueClass{Name: others, Guaranteed: least, Maximum: total, Priority: priorities["normal"]}}
	for _, x := range i.Entries("class") {
		v := class{netif.QueueClass{Name: x.Key, Guaranteed: max(bits(x, "guaranteed-rate"), least), Maximum: bits(x, "maximum-rate"), Priority: priorities["normal"]}, x.Strs("dscp")}
		if v.Maximum == 0 {
			v.Maximum = total
		}
		v.Guaranteed = min(v.Guaranteed, v.Maximum)
		if p := x.Str("priority"); p != "" {
			v.Priority = priorities[p]
		}
		if len(v.marks) == 0 {
			rest = v
		} else {
			out = append(out, v)
		}
	}
	return append(out, rest)
}

// Check implements engine.Feature.
func (f *Feature) Check(ctx context.Context, c *config.Node) error {
	all := c.Get("class-of-service").Entries("interface")
	if len(all) == 0 {
		return nil
	}
	links, err := f.net.Links()
	if err != nil {
		return err
	}
	rules := ""
	for _, i := range all {
		if slices.ContainsFunc(links, func(l netif.Link) bool { return l.Name == i.Key }) {
			rules += render(i.Key, 0, classesOf(i, bits(interfaces.Find(c, i.Key), "shaping-rate")))
		}
	}
	if _, err := f.run(ctx, ruleset(rules), "-c", "-f", "-"); err != nil {
		return fmt.Errorf("class-of-service: %w", err)
	}
	return nil
}

// Apply implements engine.Feature. Queues of interfaces without classes belong to package
// interfaces.
func (f *Feature) Apply(ctx context.Context, c *config.Node) error {
	var errs []error
	names, rules := map[string][]string{}, ""
	if all := c.Get("class-of-service").Entries("interface"); len(all) > 0 {
		links, err := f.net.Links()
		if err != nil {
			return err
		}
		for _, i := range all {
			at := slices.IndexFunc(links, func(l netif.Link) bool { return l.Name == i.Key })
			if at < 0 || !links[at].Up { // package interfaces has complained, or it is disabled
				continue
			}
			rate := bits(interfaces.Find(c, i.Key), "shaping-rate")
			var queues []netif.QueueClass
			classes := classesOf(i, rate)
			for _, x := range classes {
				names[i.Key] = append(names[i.Key], x.Name)
				queues = append(queues, x.QueueClass)
			}
			// The kernel would go on to count for a class with another name.
			old, has := f.named[i.Key], links[at].Shaping
			if old != nil && !slices.Equal(old, names[i.Key]) && has != nil && has.Shared {
				if err := f.net.SetShaping(i.Key, 0); err != nil {
					errs = append(errs, fmt.Errorf("class-of-service interface %s: %w", i.Key, err))
				}
			}
			index, err := f.net.SetClasses(i.Key, rate, queues)
			if err != nil {
				errs = append(errs, fmt.Errorf("class-of-service interface %s: %w", i.Key, err))
				continue
			}
			rules += render(i.Key, index, classes)
		}
	}
	f.named = names
	f.names(names)
	return errors.Join(append(errs, f.load(ctx, rules))...)
}

const (
	tables = "table netdev axion_qos\ndelete table netdev axion_qos\ntable inet axion_qos\ndelete table inet axion_qos\n"
	// own gives the class to what the router sends itself, which cannot be told later. Nothing
	// that arrives has such a priority. Answers to connection attempts are not in it: anybody can
	// cause them.
	own = `table inet axion_qos {
	chain own {
		type filter hook output priority filter + 20; policy accept;
		tcp sport 179 tcp flags & (syn | rst) == 0 meta priority set %[1]s
		tcp dport 179 tcp flags & rst == 0 meta priority set %[1]s
		udp dport { 3784, 3785, 4784 } meta priority set %[1]s
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } meta priority set %[1]s
	}
}
`
)

// ruleset replaces all rules. Without any, there are no tables.
func ruleset(rules string) string {
	if rules == "" {
		return tables
	}
	return tables + fmt.Sprintf(own, netif.ClassID(0)) + "table netdev axion_qos {\n" + rules + "}\n"
}

// render puts packets into the classes of an interface. Chains are bound to the device. Its
// number in the comment makes them load again if another one gets the name.
func render(name string, index int, classes []class) string {
	var b strings.Builder
	set := func(match string, i int) { fmt.Fprintf(&b, "\t\t%smeta priority set %s\n", match, netif.ClassID(i)) }
	fmt.Fprintf(&b, "\tchain c_%s { # device %d\n\t\ttype filter hook egress device \"%[1]s\" priority filter; policy accept;\n", name, index)
	fmt.Fprintf(&b, "\t\tmeta priority %s accept\n", netif.ClassID(0))
	// The packet may have a class of another interface, where it was sent before.
	set("", len(classes)-1)
	for i, x := range classes {
		if len(x.marks) > 0 {
			for _, family := range []string{"ip", "ip6"} {
				set(family+" dscp "+nft.Set(firewall.Codes(x.marks))+" ", i)
			}
		}
	}
	set("meta protocol arp ", 0) // without it, nobody can send anything
	b.WriteString("\t}\n")
	return b.String()
}

// load replaces the rules.
func (f *Feature) load(ctx context.Context, rules string) error {
	if f.active != nil && *f.active == rules {
		return nil
	}
	if f.active = nil; rules == "" {
		// A kernel may not know the family netdev at all, which matters to nobody without classes.
		have, err := f.run(ctx, "", "list", "tables")
		if err != nil {
			return fmt.Errorf("class-of-service: %w", err)
		}
		if !strings.Contains(string(have), " axion_qos\n") {
			f.active = &rules
			return nil
		}
	}
	if _, err := f.run(ctx, ruleset(rules), "-f", "-"); err != nil {
		return fmt.Errorf("class-of-service: %w", err)
	}
	f.active = &rules
	return nil
}
