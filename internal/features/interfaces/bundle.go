package interfaces

import (
	"errors"
	"fmt"
	"slices"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/schema"
)

const maxMembers = 16

// cardType is a network card itself, without its units.
var cardType = schema.Pointing(schema.Match("<ethN>", `eth`+number), Path, func(_ string, path []string) string { return path[1] })

func bundleNode() *schema.Node {
	return &schema.Node{Name: "bundle", Help: "Several cards that work as one (bondN only)", Children: []*schema.Node{
		{Name: "member", Help: "Card in this bundle. It has no addresses or units of its own", Kind: schema.LeafList, Type: cardType},
		{Name: "no-lacp", Help: "Use all members with a link, without asking the other side", Kind: schema.Flag},
		{Name: "lacp-rate", Help: "How often the other side sends: every second (fast) or every 30 (slow). Default: slow", Kind: schema.Leaf, Type: schema.Enum("fast", "slow")},
		{Name: "lacp-passive", Help: "Wait until the other side starts to speak LACP", Kind: schema.Flag},
		{Name: "minimum-members", Help: "The bundle is down if fewer members work, with LACP only. Default: 1", Kind: schema.Leaf, Type: schema.Uint(1, maxMembers)},
	}}
}

// members returns the bundles by the names of their cards.
func members(c *config.Node) map[string]string {
	out := map[string]string{}
	for _, i := range c.Entries("interfaces") {
		for _, m := range i.Get("bundle").Strs("member") {
			out[m] = i.Key
		}
	}
	return out
}

// Uses tells whether the configuration refers to a card.
func Uses(c *config.Node, card string) bool {
	return c.Entry("interfaces", card) != nil || members(c)[card] != "" || ports(c)[card] != ""
}

func bundling(b *config.Node) netif.Bundling {
	if b.Has("no-lacp") {
		return netif.Bundling{}
	}
	return netif.Bundling{LACP: true, Fast: b.Str("lacp-rate") == "fast", Passive: b.Has("lacp-passive")}
}

func validateBundles(c *config.Node, owner map[string]string) (errs []error) {
	for _, i := range c.Entries("interfaces") {
		fail := func(format string, a ...any) {
			errs = append(errs, fmt.Errorf("interfaces "+i.Key+": "+format, a...))
		}
		b := i.Get("bundle")
		if bundle := kindOf(i.Key) == netif.Bundle; !bundle {
			if b != nil {
				fail("only bondN interfaces can have a bundle section")
			}
			continue
		}
		list := b.Strs("member")
		if len(list) == 0 || len(list) > maxMembers {
			fail("bundle needs 1 to %d members", maxMembers)
		}
		if n := b.Int("minimum-members", 1); n > max(len(list), 1) {
			fail("minimum-members is %d, but there are only %d members", n, len(list))
		}
		if b.Has("no-lacp") && (b.Has("lacp-rate") || b.Has("lacp-passive") || b.Has("minimum-members")) {
			fail("lacp-rate, lacp-passive and minimum-members have no effect with no-lacp")
		}
		for _, m := range list {
			if o := owner[m]; o != "" {
				fail("%s is already a member of %s", m, o)
			}
			owner[m] = i.Key
			card := c.Entry("interfaces", m)
			for _, name := range []string{"family", "unit", "mtu", "mac-address", "shaping-rate"} {
				if card.Has(name) || len(card.Entries(name)) > 0 {
					fail("member %s must not have %s, which belongs to %s", m, name, i.Key)
				}
			}
		}
	}
	return errs
}

// adopt recognizes bundles and bridges that an earlier process has made in a container, by
// cards that should be on their own now. Otherwise they would stay, with the address that now
// belongs to the card. A bundle with other cards is that of somebody else. Bridges have names
// that nobody else uses.
func (f Feature) adopt(links []netif.Link, wanted []Interface, member, port map[string]string) {
	if f.Shared == nil {
		return
	}
	others := map[string]bool{}
	for _, l := range links {
		known := slices.ContainsFunc(wanted, func(i Interface) bool { return i.Name == l.Name })
		if known && l.Port != nil && l.Port.Bridge != port[l.Name] {
			f.Shared[l.Name], f.Shared[l.Port.Bridge] = true, true
		}
		if l.Member != nil && (member[l.Name] != "" || !known) {
			others[l.Member.Bundle] = true
		}
	}
	for _, l := range links {
		if l.Member != nil && !others[l.Member.Bundle] {
			f.Shared[l.Name], f.Shared[l.Member.Bundle] = true, true
		}
	}
}

// leave takes interfaces out of bundles and bridges that they no longer belong to, before
// those are deleted. Cards come back from bundles like new ones, so the links are read again.
func (f Feature) leave(links []netif.Link, member, port map[string]string, note func(string, error)) []netif.Link {
	left := false
	for _, l := range links {
		if f.Shared != nil && !f.Shared[l.Name] {
			continue
		}
		if l.Member != nil && l.Member.Bundle != member[l.Name] {
			note(l.Name, f.Net.Leave(l.Name))
			left = true
		}
		if l.Port != nil && l.Port.Bridge != port[l.Name] {
			note(l.Name, f.disconnect(l))
			left = true
		}
	}
	if left {
		if again, err := f.Net.Links(); err != nil {
			note("members", err)
		} else {
			return again
		}
	}
	return links
}

// join brings the members into a bundle. One that is broken does not keep the others out.
func (f Feature) join(links []netif.Link, bundle netif.Link, i Interface) error {
	b := i.Get("bundle")
	var errs []error
	if want := b.Int("minimum-members", 1); bundle.Bundled == nil || bundle.Bundled.Minimum != want {
		if err := f.Net.SetMinimum(i.Name, want); err != nil {
			errs = append(errs, fmt.Errorf("minimum-members: %w", err))
		}
	}
	mac := i.Str("mac-address")
	for _, name := range b.Strs("member") {
		if err := f.joinOne(links, name, i); err != nil {
			errs = append(errs, fmt.Errorf("member %s: %w", name, err))
			continue
		}
		// That of the first member, which does not depend on the order in which they came.
		if h := find(links, name).Hardware; mac == "" && h != nil {
			mac = h.PermanentMAC
		}
	}
	if mac != "" {
		// Joining may have changed it.
		now, err := f.Net.Links()
		if l := find(now, i.Name); err != nil || l != nil && l.MAC != mac {
			if err := f.Net.SetMAC(i.Name, mac); err != nil {
				errs = append(errs, fmt.Errorf("mac-address %s: %w", mac, err))
			}
		}
	}
	return errors.Join(errs...)
}

// withoutSpeed is the driver of virtual cards that only know the speed that they are told.
const withoutSpeed = "virtio_net"

// usual is what they are told for LACP. Members with different speeds do not work together.
var usual = netif.LinkMode{Speed: 10000, Duplex: "full"}

func (f Feature) joinOne(links []netif.Link, name string, bundle Interface) error {
	l := find(links, name)
	if l == nil {
		return errors.New("does not exist")
	}
	if f.Shared != nil {
		f.Shared[name] = true
	}
	card := bundle.root.Entry("interfaces", name)
	// The kernel speaks LACP only with cards that know their speed, and looks when they join.
	mode := f.setMode(*l, card.Str("speed"), card.Str("duplex"))
	if h := l.Hardware; h != nil && h.Driver == withoutSpeed && h.LinkMode != usual && !card.Has("speed") && !bundle.Get("bundle").Has("no-lacp") {
		mode = errors.Join(mode, f.Net.SetLinkMode(name, usual))
	}
	// Before it joins, as some cards lose their signal for a moment.
	mode = errors.Join(mode, f.Net.SetOffloads(name, offloads(Interface{Name: name, Node: card})))
	if l.Member == nil || l.Member.Bundle != bundle.Name {
		errs := []error{f.shape(*l, ""), f.Net.SetAdvertised(name, false, false), f.syncAddresses(*l, nil)}
		if l.Instance != "" {
			errs = append(errs, f.Net.SetInstance(name, ""))
		}
		// Only a clean card joins: later, nobody looks at this again.
		if err := errors.Join(errs...); err != nil {
			return errors.Join(mode, err)
		}
		if err := f.Net.Join(name, bundle.Name); err != nil {
			return errors.Join(mode, err)
		}
		l.Up = true // the kernel does that
	}
	errs := []error{mode}
	if up := !card.Has("disable"); up != l.Up {
		errs = append(errs, f.Net.SetUp(name, up))
	}
	return errors.Join(errs...)
}
