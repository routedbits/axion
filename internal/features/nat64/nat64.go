// Package nat64 configures how IPv6 hosts reach IPv4 ones.
package nat64

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/prefixlist"
	"github.com/routedbits/axion/internal/nat64"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/nft"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/vrf"
)

const (
	defaultClients  = 4096
	defaultSessions = 1000
	defaultMTU      = 1500
	// Below the ports that the router uses for its own connections, which begin at 32768.
	defaultPorts = "1024-32767"
	minPoolBits  = 16

	outsideInstance = "outside-routing-instance"
	allowPrivate    = "allow-private-destinations"
	perNetwork      = "maximum-clients-per-network"
)

// Feature implements engine.Feature.
type Feature struct {
	// SetTranslation creates the interfaces, or removes them.
	SetTranslation func(*netif.Translation) error
	// Translator runs between them.
	Translator Translator

	table nft.Table

	mu    sync.Mutex
	state State // what is configured
}

// Translator is the part of nat64.Manager that the feature needs.
type Translator interface {
	Configure(*nat64.Options) error
	Status() (nat64.Status, bool)
	Now() (nat64.Status, bool, error)
	Clients() ([]nat64.Client, error)
}

// New returns the feature.
func New(run nft.Run, set func(*netif.Translation) error, t Translator) *Feature {
	return &Feature{SetTranslation: set, Translator: t, table: nft.Table{Run: run, Name: "inet axion_nat64"}}
}

// Name implements engine.Feature.
func (*Feature) Name() string { return "nat64" }

// pool is an IPv4 address, or a prefix of several.
var pool = schema.Func("<address|prefix/length>", func(s string) (string, error) {
	if !strings.Contains(s, "/") {
		return schema.IPv4.Parse(s)
	}
	s, err := schema.Prefix.Parse(s)
	if err != nil {
		return "", err
	}
	p := netip.MustParsePrefix(s)
	if !p.Addr().Is4() || p.Bits() < minPoolBits {
		return "", fmt.Errorf("%q is not an IPv4 prefix of at least %d bits", s, minPoolBits)
	}
	return strings.TrimSuffix(s, "/32"), nil
})

// Schema implements engine.Feature.
func (*Feature) Schema() []*schema.Node {
	outside := vrf.Selector()
	outside.Name, outside.Help = outsideInstance, "Routing instance of the IPv4 side (default: default)"
	inside := vrf.Selector()
	inside.Help = "Routing instance of the IPv6 clients (default: default)"
	return []*schema.Node{schema.NewContainer("nat", "Network address translation (NAT)",
		schema.NewContainer("nat64", "NAT64: access to IPv4 hosts for IPv6-only hosts. Requires a separate DNS64 resolver",
			schema.NewLeaf("prefix", fmt.Sprintf("IPv6 prefix of 96 bits that represents the IPv4 addresses (default: %s)", nat64.WellKnown), schema.Prefix),
			schema.NewContainer("from", "Clients",
				schema.NewLeafList("source-address", "IPv6 prefix of the clients", schema.Prefix),
				schema.NewLeafList("interface", "Incoming interface (default: all)", interfaces.NameType)),
			schema.NewContainer("then", "IPv4 source address after translation",
				schema.NewFlag("masquerade", "Use the address of the outgoing interface"),
				schema.NewLeaf("address", "Use this address, or the addresses of this prefix. Each client keeps the same address", pool),
				schema.NewLeaf("port", fmt.Sprintf("TCP and UDP port range (default: %s)", defaultPorts), schema.PortRange)),
			schema.NewFlag(allowPrivate, "Allow private and other special-purpose IPv4 destinations, requires a custom prefix"),
			schema.NewLeaf("maximum-clients", fmt.Sprintf("Maximum number of client addresses (default: %d)", defaultClients), schema.Uint(1, nat64.MaxClients)),
			schema.NewLeaf(perNetwork, "Maximum number of client addresses in each /64 (default: a quarter of maximum-clients, or all if source-address is a single /64)", schema.Uint(1, nat64.MaxClients)),
			schema.NewLeaf("maximum-sessions", fmt.Sprintf("Maximum number of sessions of each client (default: %d)", defaultSessions), schema.Uint(1, 65535)),
			schema.NewLeaf("mtu", fmt.Sprintf("Smallest MTU in the network of the clients (default: %d)", defaultMTU), schema.Uint(1280, 9216)),
			inside, outside))}
}

// of returns the configuration, or nil.
func of(c *config.Node) *config.Node { return c.Get("nat", "nat64") }

func prefix(n *config.Node) netip.Prefix {
	if p, err := netip.ParsePrefix(n.Str("prefix")); err == nil {
		return p
	}
	return nat64.WellKnown
}

// addresses returns the pool, which is not valid with masquerade.
func addresses(n *config.Node) netip.Prefix {
	s := n.Get("then").Str("address")
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen())
	}
	p, _ := netip.ParsePrefix(s) // the schema has checked it
	return p
}

// Validate implements engine.Feature.
func (*Feature) Validate(c *config.Node) []error {
	n := of(c)
	if n == nil {
		return nil
	}
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf("nat nat64: "+format, a...)) }
	p := prefix(n)
	switch a := p.Addr(); {
	case !a.Is6() || p.Bits() != 96:
		fail("prefix %s is not an IPv6 prefix of 96 bits", p)
	case a.As16()[8] != 0:
		fail("prefix %s: bits 64 to 71 have to be zero (RFC 6052)", p)
	case a.IsMulticast() || a.IsLinkLocalUnicast() || p.Contains(netip.IPv6Unspecified()) || a.Is4In6():
		fail("prefix %s cannot be routed", p)
	}
	from, then := n.Get("from"), n.Get("then")
	if !from.Has("source-address") {
		// Without it, everybody could use this router to hide.
		fail("from needs source-address")
	}
	for _, s := range from.Strs("source-address") {
		if netip.MustParsePrefix(s).Addr().Is4() {
			fail("source-address %s: the clients have IPv6 addresses", s)
		}
	}
	if then.Has("masquerade") == then.Has("address") {
		fail("then needs either masquerade or address")
	}
	if a := addresses(n); a.IsValid() && (a.Addr().IsMulticast() || a.Addr().IsLoopback() || a.Addr().IsUnspecified() || reserved.Overlaps(a)) {
		fail("address %s cannot be the address of a host", then.Str("address"))
	}
	if n.Has(allowPrivate) && p == nat64.WellKnown {
		fail("%s needs a prefix of your own: %s is only for public addresses (RFC 6052)", allowPrivate, p)
	}
	if n.Int(perNetwork, 0) > n.Int("maximum-clients", defaultClients) {
		fail("%s %s is more than maximum-clients %d", perNetwork, n.Str(perNetwork), n.Int("maximum-clients", defaultClients))
	}
	return errs
}

// share is how many clients one network of 64 bits may have. Somebody in it can invent as many
// addresses as they like, and must not keep the clients of other networks out. If there are no
// others, a part would only be a smaller limit.
func share(n *config.Node) int {
	all := n.Int("maximum-clients", defaultClients)
	networks := map[netip.Prefix]bool{}
	for _, p := range prefixlist.Parse(n.Get("from").Strs("source-address")) {
		if p.Bits() < 64 {
			networks = nil
			break
		}
		networks[netip.PrefixFrom(p.Addr(), 64).Masked()] = true
	}
	if len(networks) == 1 {
		return n.Int(perNetwork, all)
	}
	return n.Int(perNetwork, max(1, all/4))
}

// Check implements engine.Feature.
func (f *Feature) Check(ctx context.Context, c *config.Node) error {
	if of(c) == nil {
		return nil
	}
	return explain(f.table.Check(ctx, render(c)))
}

// Apply implements engine.Feature.
func (f *Feature) Apply(ctx context.Context, c *config.Node) error {
	n := of(c)
	f.set(State{})
	if n == nil {
		// The rules go last, so that nothing passes without them.
		if err := errors.Join(f.SetTranslation(nil), f.Translator.Configure(nil)); err != nil {
			return explain(err)
		}
		return explain(f.table.Remove(ctx))
	}
	if err := f.table.Load(ctx, render(c)); err != nil {
		return explain(err)
	}
	if err := f.SetTranslation(&netif.Translation{
		Prefix: prefix(n), Instance: vrf.Selected(n), Outside: outside(n), MTU: n.Int("mtu", defaultMTU),
	}); err != nil {
		return explain(err)
	}
	if err := f.Translator.Configure(&nat64.Options{Prefix: prefix(n), Clients: n.Int("maximum-clients", defaultClients), Share: share(n)}); err != nil {
		return explain(err)
	}
	f.set(State{
		Enabled: true, Prefix: prefix(n).String(), Address: n.Get("then").Str("address"), Ports: ports(n),
		Instance: vrf.Selected(n), Outside: outside(n), Sessions: n.Int("maximum-sessions", defaultSessions),
	})
	return nil
}

func (f *Feature) set(s State) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.state = s
}

func ports(n *config.Node) string { return cmp.Or(n.Get("then").Str("port"), defaultPorts) }

func explain(err error) error {
	if err != nil {
		return fmt.Errorf("nat nat64: %w", err)
	}
	return nil
}

func outside(n *config.Node) string {
	if v := n.Str(outsideInstance); v != vrf.Default {
		return v
	}
	return ""
}

// Tracked returns conditions, in the language of nftables, for all packets that the kernel
// must remember. Those to addresses of the router itself are not included.
func Tracked(c *config.Node) (out []string) {
	n := of(c)
	if n == nil {
		return nil
	}
	out = append(out, fmt.Sprintf("iifname %q", nat64.DeviceV4))
	if a := addresses(n); a.IsValid() {
		out = append(out, "ip daddr "+nft.Prefixes([]netip.Prefix{a})) // answers
	}
	return out
}

var (
	reserved = netip.MustParsePrefix("240.0.0.0/4")
	// never are addresses that no packet should go to, whatever the configuration says.
	never = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("224.0.0.0/4"), reserved,
		// Nobody can route them, and clouds have services there that trust the machine.
		netip.MustParsePrefix("169.254.0.0/16"),
	}
	// private are those that are not unique in the internet (RFC 6890).
	private = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"),
	}
)

// refused lists the destinations that are not translated, as IPv6 clients see them.
func refused(n *config.Node) []netip.Prefix {
	l := never
	if !n.Has(allowPrivate) {
		l = append(append([]netip.Prefix{}, l...), private...)
	}
	out := make([]netip.Prefix, len(l))
	base := prefix(n).Addr().As16()
	for i, p := range l {
		a := base
		v4 := p.Addr().As4()
		copy(a[12:], v4[:])
		out[i] = netip.PrefixFrom(netip.AddrFrom16(a), 96+p.Bits())
	}
	return prefixlist.Family(out, false)
}

// Names of counters.
const (
	notAllowed  = "not-allowed"
	destination = "private-destination"
	tooMany     = "maximum-sessions"
	unsolicited = "unsolicited"
)

// render writes the content of the table.
func render(c *config.Node) string {
	n := of(c)
	from := n.Get("from")
	var b strings.Builder
	for _, name := range []string{notAllowed, destination, tooMany, unsolicited} {
		fmt.Fprintf(&b, "\tcounter %s { }\n", name)
	}
	// Clients that are forgotten may have sessions left, so there is room for more.
	fmt.Fprintf(&b, "\tset sessions { type ipv4_addr; size %d; flags dynamic; }\n", 2*n.Int("maximum-clients", defaultClients))

	sources := "ip6 saddr " + nft.Prefixes(prefixlist.Family(prefixlist.Parse(from.Strs("source-address")), false))
	clients := func(chain string, matches ...string) {
		fmt.Fprintf(&b, "\tchain %s {\n"+
			// Any router on the way to a client may send them. They are only translated if they are
			// about a packet to a client, and only leave if there is such a connection.
			"\t\ticmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept\n", chain)
		for _, match := range matches {
			fmt.Fprintf(&b, "\t\t%s%s goto destinations\n", match, sources)
		}
		fmt.Fprintf(&b, "\t\tcounter name %s reject with icmpv6 type admin-prohibited\n\t}\n", notAllowed)
	}
	clients("clients", incoming(c, from.Strs("interface"))...)
	// The router itself is a client like others, unless they have to come from somewhere.
	if from.Has("interface") {
		clients("own")
	} else {
		clients("own", "")
	}
	fmt.Fprintf(&b, "\tchain destinations {\n\t\tip6 daddr %s counter name %s reject with icmpv6 type admin-prohibited\n\t}\n", nft.Prefixes(refused(n)), destination)

	// The set may be full, and then no rule with it matches. So this one allows.
	fmt.Fprintf(&b, "\tchain counted {\n\t\tadd @sessions { ip saddr ct count %d } return\n\t\tcounter name %s reject with icmp type admin-prohibited\n\t}\n", n.Int("maximum-sessions", defaultSessions), tooMany)
	fmt.Fprintf(&b, "\tchain outgoing {\n\t\tct state { invalid, untracked } counter name %s drop\n", unsolicited)
	b.WriteString("\t\tct state new jump counted\n")
	// Servers should not send what has to be refused first. The kernel never raises it.
	mtu := netif.Translation{MTU: n.Int("mtu", defaultMTU)}.MTU4()
	fmt.Fprintf(&b, "\t\ttcp flags & (syn | rst) == syn tcp option maxseg size set %d\n\t}\n", mtu-40)

	fmt.Fprintf(&b, "\tchain forward {\n\t\ttype filter hook forward priority filter - 5; policy accept;\n")
	fmt.Fprintf(&b, "\t\toifname %q meta nfproto ipv6 jump clients\n", nat64.Device)
	fmt.Fprintf(&b, "\t\toifname %q ct state != { established, related } counter name %s drop\n", nat64.DeviceV4, unsolicited)
	for _, in := range []string{"iifname", "meta sdifname"} { // the latter in an instance
		// What was not translated, as the programs do not run (yet), would go round in circles.
		fmt.Fprintf(&b, "\t\t%s %q meta nfproto ipv6 drop\n", in, nat64.DeviceV4)
		fmt.Fprintf(&b, "\t\t%s %q jump outgoing\n", in, nat64.DeviceV4)
	}
	// Nobody else may use these addresses, which get another one below.
	fmt.Fprintf(&b, "\t\tip saddr %s iifname != %q meta sdifname != %[2]q counter name %s drop\n", nat64.Inside, nat64.DeviceV4, unsolicited)
	// Somebody could announce a route for them, and get the answers.
	fmt.Fprintf(&b, "\t\tip daddr %s oifname != %q counter name %s drop\n", nat64.Inside, nat64.DeviceV4, unsolicited)
	if a := addresses(n); a.IsValid() {
		// An answer to a client has the address of that client by now. Anything else would go
		// back to where it came from, and return.
		in := fmt.Sprintf("iifname != %q", vrf.Pattern)
		if o := outside(n); o != "" {
			in = fmt.Sprintf("iifname %q", vrf.Device(o))
		}
		fmt.Fprintf(&b, "\t\t%s ip daddr %s counter name %s drop\n", in, nft.Prefixes([]netip.Prefix{a}), unsolicited)
	}
	b.WriteString("\t}\n")
	fmt.Fprintf(&b, "\tchain output {\n\t\ttype filter hook output priority filter - 5; policy accept;\n\t\toifname %q meta nfproto ipv6 jump own\n\t}\n", nat64.Device)
	// Services of the router may trust IPv4 sources, and filters of users do not expect these.
	b.WriteString("\tchain input {\n\t\ttype filter hook input priority filter - 12; policy accept;\n")
	for _, in := range []string{"iifname", "meta sdifname"} {
		fmt.Fprintf(&b, "\t\t%s %q counter name %s reject with icmp type admin-prohibited\n", in, nat64.DeviceV4, destination)
	}
	fmt.Fprintf(&b, "\t\tip saddr %s counter name %s drop\n", nat64.Inside, unsolicited)
	b.WriteString("\t}\n")

	// Before the rules of users, which are not about these addresses.
	fmt.Fprintf(&b, "\tchain source {\n\t\ttype nat hook postrouting priority srcnat - 1; policy accept;\n")
	verb, to := "masquerade", ""
	if a := addresses(n); a.IsValid() {
		verb, to = "snat ip", a.Addr().String()
		if !a.IsSingleIP() {
			to += "-" + last(a).String()
		}
	}
	for _, x := range [][2]string{{"meta l4proto { tcp, udp } ", ":" + ports(n)}, {"", ""}} {
		rule := fmt.Sprintf("ip saddr %s %s%s", nat64.Inside, x[0], verb)
		if to+x[1] != "" {
			rule += " to " + to + x[1]
		}
		if to != "" {
			rule += " persistent"
		}
		b.WriteString("\t\t" + rule + "\n")
	}
	b.WriteString("\t}\n")
	return b.String()
}

// last is the last address of an IPv4 prefix.
func last(p netip.Prefix) netip.Addr {
	a := p.Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		a[i/8] |= 0x80 >> (i % 8)
	}
	return netip.AddrFrom4(a)
}

// incoming matches packets from one of the interfaces, all of them without one. Packets of an
// instance seem to come from its device.
func incoming(c *config.Node, names []string) (out []string) {
	if len(names) == 0 {
		return []string{""}
	}
	var plain, enslaved []string
	for _, name := range names {
		if vrf.Of(c, name) == "" {
			plain = append(plain, name)
		} else {
			enslaved = append(enslaved, name)
		}
	}
	if len(plain) > 0 {
		out = append(out, "iifname "+nft.Set(plain)+" ")
	}
	if len(enslaved) > 0 {
		out = append(out, "meta sdifname "+nft.Set(enslaved)+" ")
	}
	return out
}

// State is what is configured, and what has happened since.
type State struct {
	Enabled  bool   `json:"enabled"`
	Prefix   string `json:"prefix,omitempty"`
	Address  string `json:"address,omitempty"` // empty for those of the outgoing interfaces
	Ports    string `json:"ports,omitempty"`
	Instance string `json:"instance,omitempty"`         // of the clients
	Outside  string `json:"outside_instance,omitempty"` // of IPv4
	Sessions int    `json:"maximum_sessions,omitempty"` // of each client
	nat64.Status
	Refused
}

// Refused are packets that rules have stopped.
type Refused struct {
	Sources      uint64 `json:"refused_sources"`      // not from a client that is allowed
	Destinations uint64 `json:"refused_destinations"` // to private addresses, or to the router itself
	Excess       uint64 `json:"refused_sessions"`     // for more connections than a client may have
	Unsolicited  uint64 `json:"refused_unsolicited"`  // without a connection of a client
}

// State returns the state of this moment. That counts all clients.
func (f *Feature) State(ctx context.Context) (State, error) {
	s, on, err := f.Translator.Now()
	if err != nil || !on {
		return State{}, err
	}
	return f.with(ctx, s)
}

// Recent returns the state as of the last minute, which costs less.
func (f *Feature) Recent(ctx context.Context) (State, error) {
	s, on := f.Translator.Status()
	if !on {
		return State{}, nil
	}
	return f.with(ctx, s)
}

// Clients lists the IPv6 hosts that use it.
func (f *Feature) Clients() ([]nat64.Client, error) { return f.Translator.Clients() }

func (f *Feature) with(ctx context.Context, status nat64.Status) (State, error) {
	f.mu.Lock()
	s := f.state
	f.mu.Unlock()
	s.Status = status
	l, err := f.table.Counters(ctx)
	for _, x := range l {
		for name, n := range map[string]*uint64{notAllowed: &s.Sources, destination: &s.Destinations, tooMany: &s.Excess, unsolicited: &s.Unsolicited} {
			if x.Name == name {
				*n = x.Packets
			}
		}
	}
	return s, err
}
