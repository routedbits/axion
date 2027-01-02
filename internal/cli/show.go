package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"github.com/routedbits/axion/internal/features/nat"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/dhcp"
	"github.com/routedbits/axion/internal/dhcprelay"
	"github.com/routedbits/axion/internal/health"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/vrf"
)

const established = "Established"

// age turns a time of the router into the time since then. Both ends of the
// API have about the same time, or the console would not be on the router.
func age(stamp string) string {
	t, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return stamp
	}
	return duration(time.Since(t))
}

// duration is short and precise enough: 12d3h, 3h5m, 5m12s.
func duration(d time.Duration) string {
	s := int(max(d, 0).Seconds())
	switch {
	case s >= 86400:
		return units(s/86400, "d", s%86400/3600, "h")
	case s >= 3600:
		return units(s/3600, "h", s%3600/60, "m")
	case s >= 60:
		return units(s/60, "m", s%60, "s")
	}
	return fmt.Sprintf("%ds", s)
}

func units(n int, unit string, more int, smaller string) string {
	if more == 0 {
		return fmt.Sprintf("%d%s", n, unit)
	}
	return fmt.Sprintf("%d%s%d%s", n, unit, more, smaller)
}

// utc writes a point in time, whatever the time zone of the router or its user.
func utc(t time.Time) string {
	if !known(t) {
		return ""
	}
	return t.UTC().Format(time.DateTime) + " UTC"
}

// known is false for what has never happened. Some have no time then, others that of 1970.
func known(t time.Time) bool { return t.Unix() > 0 }

// left is the time until something ends, if it does.
func left(t time.Time) string {
	if !known(t) {
		return none
	}
	return duration(time.Until(t).Round(time.Second))
}

// count writes a large number with separators.
func count(n uint64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func mebibytes(n int64) string { return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20)) }

func (s *Shell) state(b *bird.Session) string {
	switch {
	case b.Disabled:
		return s.paint(dim, "Disabled")
	case b.State == established:
		return s.paint(green, b.State)
	case b.State == "Passive":
		return s.paint(cyan, b.State)
	}
	return s.paint(red, b.State)
}

// rests tells whether it is fine that a session is not up: it waits for others, or somebody
// has switched it off.
func rests(b *bird.Session) bool { return b.State == "Passive" || b.Disabled }

func (s *Shell) sessions(ctx context.Context) ([]*bird.Session, error) {
	return client.Get[[]*bird.Session](ctx, s.Client, "/v1/bgp/sessions", nil)
}

func completeNeighbor(s *Shell, ctx context.Context, _ []string) (out []config.Candidate) {
	l, _ := s.sessions(ctx) // only a convenience
	for _, b := range l {
		out = append(out, config.Candidate{Word: b.Neighbor, Help: strings.TrimSpace(fmt.Sprintf("AS%d %s", b.PeerAS, b.Description))})
	}
	return append(out, config.Candidate{Word: "<address>", Help: "Address of the neighbor"})
}

var (
	bgpOptions      = options{instanceOption}
	neighborOptions = options{{name: "detail", help: "Everything that is known about the session"}, instanceOption}
)

func showBGP(s *Shell, ctx context.Context, args []string) error {
	o, _, err := bgpOptions.parse(args, 0)
	if err != nil {
		if len(args) > 0 {
			if _, notAddress := netip.ParseAddr(args[0]); notAddress == nil {
				return errors.New("usage: show bgp neighbor <address>")
			}
		}
		return err
	}
	return s.bgp(ctx, o, nil, s.bgpTable)
}

// bgpSummary is what "show bgp summary" displays.
type bgpSummary struct {
	Sessions    int             `json:"sessions"`
	Established int             `json:"established"`
	Tables      []*bird.Table   `json:"tables"`
	Memory      uint64          `json:"memory_bytes"`
	Neighbors   []*bird.Session `json:"neighbors"`
}

func showBGPSummary(s *Shell, ctx context.Context, args []string) error {
	o, _, err := bgpOptions.parse(args, 0)
	if err != nil {
		return err
	}
	all, err := s.sessions(ctx)
	if err != nil {
		return err
	}
	tables, err := client.Get[bird.Summary](ctx, s.Client, "/v1/routes/summary", nil)
	if err != nil {
		return err
	}
	x := bgpSummary{Memory: tables.Memory, Tables: []*bird.Table{}, Neighbors: []*bird.Session{}}
	instance, limited := o["instance"]
	for _, t := range tables.Tables {
		if !limited || t.Instance == instance {
			x.Tables = append(x.Tables, t)
		}
	}
	for _, b := range all {
		if limited && b.Instance != instance {
			continue
		}
		x.Neighbors = append(x.Neighbors, b)
		x.Sessions++
		if b.State == established {
			x.Established++
		}
	}
	return s.show(x, func() { s.bgpSummary(x) })
}

func (s *Shell) bgpSummary(x bgpSummary) {
	s.printf("Neighbors: %d, %d established. Memory of the routing daemon: %s\n", x.Sessions, x.Established, mebibytes(int64(x.Memory)))
	for _, t := range x.Tables {
		s.printf("%s: %s destinations, %s routes\n", strings.TrimSpace(t.Instance+" "+t.Family), count(t.Networks), count(t.Routes))
	}
	s.printf("\n")
	s.bgpTable(x.Neighbors)
}

func showNeighbor(s *Shell, ctx context.Context, args []string) error {
	if view, ok := neighborView(args); ok {
		o, dest, err := neighborRouteOptions.parse(args[2:], 1)
		if err != nil {
			return err
		}
		o["neighbor"] = args[0]
		return s.routesOf(ctx, view, o, dest)
	}
	o, neighbor, err := neighborOptions.parse(args, 1)
	if err != nil {
		return err
	}
	return s.bgp(ctx, o, neighbor, func(l []*bird.Session) {
		for i, b := range l {
			if i > 0 {
				s.printf("\n")
			}
			s.bgpDetail(b, o["detail"] != "")
		}
	})
}

// neighborViews are the routes of a neighbor, by the word after its address.
var neighborViews = options{
	{name: "routes", help: "Routes from it in the routing table, after the import policy"},
	{name: "received-routes", help: "Routes as it sent them, before the import policy (needs keep-filtered)"},
	{name: "advertised-routes", help: "Routes that are sent to it"},
}

func neighborView(args []string) (view string, ok bool) {
	if len(args) < 2 {
		return "", false
	}
	x, err := neighborViews.find(args[1])
	return map[string]string{"received-routes": bird.Received, "advertised-routes": bird.Advertised}[x.name], err == nil
}

func completeShowNeighbor(s *Shell, ctx context.Context, args []string) []config.Candidate {
	if _, ok := neighborView(args); ok {
		return neighborRouteOptions.completer(completeRoute)(s, ctx, args[2:])
	}
	out := neighborOptions.completer(completeNeighbor)(s, ctx, args)
	if len(args) == 1 && neighborOptions.isValue(args[0]) {
		for _, v := range neighborViews {
			out = append(out, config.Candidate{Word: v.name, Help: v.help})
		}
	}
	return out
}

// bgp shows the sessions of an instance, or those with a neighbor.
func (s *Shell) bgp(ctx context.Context, o map[string]string, neighbor []string, text func([]*bird.Session)) error {
	all, err := s.sessions(ctx)
	if err != nil {
		return err
	}
	l := []*bird.Session{}
	for _, b := range all {
		if _, limited := o["instance"]; (!limited || b.Instance == o["instance"]) && (len(neighbor) == 0 || sameAddress(b.Neighbor, neighbor[0])) {
			l = append(l, b)
		}
	}
	if len(neighbor) > 0 && len(l) == 0 {
		return fmt.Errorf("there is no neighbor %s", neighbor[0])
	}
	return s.show(l, func() { text(l) })
}

func sameAddress(neighbor, address string) bool {
	a, err := netip.ParseAddr(address)
	return neighbor == address || err == nil && bird.SameNeighbor(neighbor, a)
}

// bgpFields are the columns of lists of sessions.
var bgpFields = []field{
	{name: "Neighbor"}, instance, {name: "AS", right: true}, {name: "State"}, lasting,
	{name: "IPv4", right: true, rank: 4}, {name: "IPv6", right: true, rank: 4},
	description,
}

// neighborName is for text, where the instance has no column.
func neighborName(b *bird.Session) string {
	if b.Instance == "" {
		return b.Neighbor
	}
	return b.Neighbor + " in " + b.Instance
}

func (s *Shell) bgpTable(l []*bird.Session) {
	s.sorted(bgpFields, each(l, func(b *bird.Session) []string { return append(s.bgpCells(b), cmp.Or(b.Description, none)) }))
}

// bgpCells are all but the description. They count the routes that the import policy has
// accepted: BIRD only knows how many were sent if the rejected ones are kept.
func (s *Shell) bgpCells(b *bird.Session) []string {
	as, accepted := none, map[string]string{}
	if b.PeerAS != 0 { // one that waits for any neighbor
		as = strconv.FormatUint(uint64(b.PeerAS), 10)
	}
	for _, f := range b.Families {
		if b.State == established || f.Imported > 0 { // graceful restart keeps them for a while
			accepted[f.Name] = count(f.Imported)
		}
	}
	return []string{b.Neighbor, cmp.Or(b.Instance, vrf.Default), as, s.state(b), cmp.Or(age(b.Since), none), cmp.Or(accepted[bird.Inet], none), cmp.Or(accepted[bird.Inet6], none)}
}

// familyFields are the columns of the families of a session.
var familyFields = []field{
	{name: "  Family"}, {name: "Accepted", right: true}, {name: "Rejected", right: true}, {name: "Active", right: true}, {name: "Advertised", right: true}, {name: "Limit", right: true},
	{name: "Updates in", right: true, rank: 4}, {name: "Withdraws in", right: true, rank: 6}, {name: "Updates out", right: true, rank: 5}, {name: "Withdraws out", right: true, rank: 7},
}

func (s *Shell) bgpDetail(b *bird.Session, all bool) {
	s.title(b.Neighbor, fmt.Sprintf(", AS %d", b.PeerAS))
	facts := [][2]string{
		{"State", lasts(s.state(b), age(b.Since))}, {"Description", b.Description}, {"Instance", cmp.Or(b.Instance, vrf.Default)}, {"Local address", b.LocalAddress}, {"Local AS", fmt.Sprint(b.LocalAS)},
		{"Router ID", b.PeerID}, {"Session", b.Kind}, {"Hold timer", b.HoldTimer}, {"Keepalive timer", b.KeepaliveTimer},
	}
	if all {
		since := b.Since
		if t, err := time.Parse(time.RFC3339, since); err == nil {
			since = utc(t)
		}
		facts = append(facts, [][2]string{{"Send hold timer", b.SendHoldTimer}, {"Next attempt", b.ConnectDelay}, {"Waiting to be sent", b.Pending},
			{"In this state since", since}, {"Also", strings.Join(b.Other, "; ")}}...)
	} else {
		var names []string
		for _, c := range b.Capabilities {
			names = append(names, c.Name)
		}
		facts = append(facts, [2]string{"Capabilities", strings.Join(names, ", ")})
	}
	s.facts(append(facts, [2]string{"Last error", b.LastError}))
	if len(b.Families) > 0 {
		s.list(familyFields, each(b.Families, func(f *bird.Family) []string {
			limit := none
			if f.Limit > 0 {
				limit = count(f.Limit)
			}
			return []string{"  " + f.Name, count(f.Imported), count(f.Filtered), count(f.Active), count(f.Exported), limit,
				count(f.UpdatesReceived), count(f.WithdrawsReceived), count(f.UpdatesSent), count(f.WithdrawsSent)}
		}))
	}
	if !all {
		return
	}
	s.capabilities(b)
	for _, f := range b.Families {
		s.familyDetail(f)
	}
}

// capabilities compares both sides: only what both have is in use.
func (s *Shell) capabilities(b *bird.Session) {
	if len(b.Capabilities)+len(b.LocalCapabilities) == 0 {
		return
	}
	var names []string
	sides := [2]map[string]string{{}, {}}
	for i, l := range [][]*bird.Capability{b.LocalCapabilities, b.Capabilities} {
		for _, c := range l {
			if !slices.Contains(names, c.Name) {
				names = append(names, c.Name)
			}
			sides[i][c.Name] = cmp.Or(strings.Join(c.Details, ", "), "yes")
		}
	}
	s.printf("\n")
	s.list([]field{{name: "  Capability"}, {name: "This router"}, {name: "Neighbor"}}, each(names, func(n string) []string {
		return []string{"  " + n, cmp.Or(sides[0][n], none), cmp.Or(sides[1][n], none)}
	}))
}

func (s *Shell) familyDetail(f *bird.Family) {
	s.printf("\n  %s\n", s.paint(bold, f.Name))
	var limits []string
	for _, l := range f.Limits {
		text := fmt.Sprintf("%s %s, then %s", l.Name, count(l.Routes), cmp.Or(l.Action, "nothing"))
		if l.Hit {
			text += s.paint(red, " (reached)")
		}
		limits = append(limits, text)
	}
	preference := ""
	if f.Preference > 0 {
		preference = strconv.FormatUint(f.Preference, 10)
	}
	s.facts([][2]string{{"  State", f.State}, {"  Import", f.ImportState}, {"  Export", f.ExportState}, {"  Announced next hop", f.NextHop},
		{"  Preference", preference}, {"  Limits", strings.Join(limits, "; ")}, {"  Prefixes to be sent", count(f.Pending)}})
	if len(f.Changes) == 0 {
		return
	}
	s.list([]field{{name: "    Changes"}, {name: "Received", right: true}, {name: "Rejected", right: true}, {name: "Filtered", right: true}, {name: "Ignored", right: true, rank: 5},
		{name: "Over limit", right: true, rank: 4}, {name: "Accepted", right: true}}, each(f.Changes, func(c *bird.Changes) []string {
		return []string{"    " + c.Name, count(c.Received), count(c.Rejected), count(c.Filtered), count(c.Ignored), count(c.Limited), count(c.Accepted)}
	}))
}

var clearOptions = options{{name: "soft", help: "Keep the session and only exchange the routes again"}, instanceOption}

func clearBGP(s *Shell, ctx context.Context, args []string) error {
	o, neighbor, err := clearOptions.parse(args, 1)
	if err != nil {
		return err
	}
	if len(neighbor) != 1 {
		return errors.New("usage: clear bgp neighbor <address> [soft] [instance <instance>]")
	}
	soft := o["soft"] != ""
	if !soft && !s.Confirm("This interrupts the session. Continue?") {
		return nil
	}
	return s.Client.Do(ctx, "POST", "/v1/bgp/clear", nil, api.ClearRequest{Instance: o["instance"], Neighbor: neighbor[0], Soft: soft}, nil)
}

// anyRoute are options for routes of all protocols, behind those for the family.
var anyRoute = options{
	{name: "detail", help: "Everything that is known about each route"},
	{name: "active", help: "Only routes that are used, the best of each prefix"},
	instanceOption,
	{name: "after", value: "<prefix>", help: "Continue behind this prefix"},
	{name: "orlonger", help: "Also the routes inside of the prefix"},
	{name: "count", help: "Only the number of routes"},
}

// bgpFilters are for what only BGP has.
var bgpFilters = options{
	{name: "origin-as", value: "<as>", help: "Last AS in the path, which announces the route"},
	{name: "through-as", value: "<as>", help: "Any AS in the path"},
	{name: "neighbor-as", value: "<as>", help: "First AS in the path"},
	{name: "as-path", value: "<expression>", help: `Regular expression of whole AS numbers, such as "174 .* 13335$"`},
	{name: "as-path-length", value: "<number[-number]>", help: "Number of AS in the path"},
	{name: "community", value: "<community>", help: "Standard, large or extended community, * at the end matches any value"},
	{name: "rpki", value: "<state>", choices: []string{"valid", "invalid", "unknown"}, help: "Result of origin validation"},
}

var (
	routeOptions = slices.Concat(options{{name: bird.Inet, help: "IPv4, which is the default"}, {name: bird.Inet6, help: "IPv6"},
		{name: "neighbor", value: "<address>", help: "Routes from a BGP neighbor", dynamic: completeNeighbor}}, anyRoute)
	bgpRouteOptions = slices.Concat(routeOptions, bgpFilters)
	// neighborRouteOptions are for a command that has the neighbor already.
	neighborRouteOptions = slices.Concat(options{{name: bird.Inet, help: "Only IPv4"}, {name: bird.Inet6, help: "Only IPv6"}}, anyRoute, bgpFilters)
)

var completeRoute = hint("<address|prefix|name>", "Best match for an address or for those of a name, or an exact prefix")

func showRoute(view, protocol string, known options) func(*Shell, context.Context, []string) error {
	return func(s *Shell, ctx context.Context, args []string) error {
		o, dest, err := known.parse(args, 1)
		if err != nil {
			return err
		}
		if (view == bird.Advertised || view == bird.Received) && o["neighbor"] == "" {
			return fmt.Errorf("usage: show route %s [<address|prefix|name>] neighbor <address> [instance <instance>]", view)
		}
		if o[bird.Inet]+o[bird.Inet6]+o["neighbor"] == "" && len(dest) == 0 {
			family := map[bool]string{true: bird.Inet6, false: bird.Inet}[strings.Contains(o["after"], ":")]
			o[family] = family
		}
		o["protocol"] = protocol
		return s.routesOf(ctx, view, o, dest)
	}
}

func (s *Shell) routesOf(ctx context.Context, view string, o map[string]string, dest []string) error {
	if o[bird.Inet] != "" && o[bird.Inet6] != "" {
		return errors.New("inet and inet6 exclude each other")
	}
	q := bird.RouteQuery{View: view, Family: o[bird.Inet] + o[bird.Inet6], Instance: o["instance"], For: strings.Join(dest, ""), Neighbor: o["neighbor"], Active: o["active"] != "", After: o["after"], Protocol: o["protocol"],
		OrLonger: o["orlonger"] != "", Count: o["count"] != "", OriginAS: o["origin-as"], NeighborAS: o["neighbor-as"], ThroughAS: o["through-as"],
		ASPath: o["as-path"], PathLength: o["as-path-length"], Community: o["community"], RPKI: o["rpki"]}
	r, err := s.Client.Routes(ctx, q)
	if err != nil {
		return err
	}
	if q.Count && !s.json {
		s.printf("%s\n", count(uint64(r.Total)))
		return nil
	}
	if s.json {
		return s.show(r, nil)
	}
	if r.Lookup != nil {
		s.lookup(*r.Lookup, len(r.Routes) > 0)
		if len(r.Routes) == 0 {
			return nil
		}
	}
	for shown, rest := 0, endPages; ; {
		if o["detail"] == "" || len(r.Routes) == 0 {
			s.routes(r.Routes)
		} else {
			for i, x := range r.Routes {
				if shown+i > 0 {
					s.printf("\n")
				}
				s.routeDetail(x)
			}
		}
		shown += len(r.Routes)
		if !r.Truncated {
			return nil
		}
		// Who pages gets the next routes when the last ones have been seen.
		m, paged := s.Out.(*pager)
		if paged && m.all {
			rest--
		}
		if !paged || m.quit || m.view != "" || rest == 0 || q.For != "" && !q.OrLonger {
			s.printf("%s of %s routes are shown.\n", count(uint64(shown)), count(uint64(r.Total)))
			return nil
		}
		q.After = r.Routes[len(r.Routes)-1].Prefix
		if r, err = s.Client.Routes(ctx, q); err != nil {
			return err
		}
	}
}

// lookup tells which addresses the routes are for.
func (s *Shell) lookup(l api.Lookup, found bool) {
	list := func(l []netip.Addr) string {
		var out []string
		for _, a := range l {
			out = append(out, a.String())
		}
		return strings.Join(out, ", ")
	}
	s.paragraph(l.Name + " is " + list(l.Addresses) + andMore(l.More))
	for _, f := range l.Failed {
		s.printf("The lookup for %s failed\n", f)
	}
	if len(l.Without) > 0 {
		s.paragraph("No route found for " + list(l.Without))
	}
	if found {
		s.printf("\n")
	}
}

// endPages is how many pages of routes are loaded after "G, to the end": a full table
// has more than a thousand of them.
const endPages = 10

// wellKnown are the names of communities with a meaning for all networks.
var wellKnown = map[string]string{
	"65535:0": "graceful-shutdown", "65535:1": "accept-own", "65535:6": "llgr-stale", "65535:7": "no-llgr", "65535:666": "blackhole",
	"65535:65281": "no-export", "65535:65282": "no-advertise", "65535:65283": "no-export-subconfed", "65535:65284": "no-peer",
}

// inactive is what the active route is better at, as seen from the one that is not.
var inactive = map[string]string{
	bird.ByPreference: "lower preference", bird.ByNextHop: "no route to the next hop", bird.ByStale: "stale, the neighbor is gone",
	bird.ByLocalPreference: "lower local preference", bird.ByAIGP: "higher accumulated IGP metric", bird.ByPathLength: "longer AS path",
	bird.ByOrigin: "worse origin", bird.ByMED: "higher MED", bird.ByExternal: "from an internal neighbor", bird.ByIGPMetric: "higher metric to the next hop",
	bird.ByRouterID: "higher router ID", bird.ByClusterList: "longer cluster list", bird.ByAddress: "higher address of the neighbor",
}

func (s *Shell) routeDetail(r *bird.Route) {
	state := "not active"
	if r.Active {
		state = s.paint(green, "active")
	}
	s.title(r.Prefix, ", "+r.Protocol)
	var communities []string
	for _, c := range strings.Fields(r.Communities) {
		if name := wellKnown[c]; name != "" {
			c += " (" + name + ")"
		}
		communities = append(communities, c)
	}
	path, atomic := r.ASPath, ""
	if n := len(strings.Fields(path)); n > 0 && !strings.ContainsAny(path, "{(") && !strings.HasSuffix(path, bird.Cut) {
		path = fmt.Sprintf("%s (length %d)", path, n)
	} else if path == "" && r.Protocol == "BGP" {
		path = "empty, from this AS"
	}
	if r.AtomicAggregate {
		atomic = "yes"
	}
	s.facts([][2]string{
		{"State", state}, {"Inactive reason", inactive[r.InactiveReason]}, {"Age", age(r.Age)}, {"Type", r.Type}, {"Next hop", strings.Join(r.NextHops, ", ")}, {"Preference", strconv.Itoa(r.Preference)}, {"Received from", r.From},
		{"BGP next hop", r.BGPNextHop}, {"Resolved via", r.ResolvedVia}, {"Metric to it", r.IGPMetric},
		{"AS path", path}, {"RPKI", s.validity(r.RPKI)}, {"Origin", r.Origin}, {"Local preference", r.LocalPref}, {"MED", r.MED},
		{"Communities", strings.Join(communities, ", ")}, {"Extended communities", strings.Join(strings.Fields(r.ExtendedCommunities), ", ")},
		{"Originator ID", r.OriginatorID}, {"Cluster list", r.ClusterList}, {"Aggregator", r.Aggregator}, {"Atomic aggregate", atomic},
		{"Only to customer", r.OnlyToCustomer}, {"Accumulated IGP metric", r.AIGP}, {"Also", strings.Join(r.Other, "; ")},
	})
}

// validity colors a state of RPKI.
func (s *Shell) validity(state string) string {
	switch state {
	case "valid":
		return s.paint(green, state)
	case "invalid":
		return s.paint(red, state)
	}
	return state
}

// routeFields are the columns of lists of routes. Without RPKI servers, there is no state.
var routeFields = []field{
	{name: "  Prefix"}, {name: "Protocol"}, {name: "Next hop"}, {name: "Interface", rank: 1}, {name: "Age", rank: 2},
	{name: "RPKI", rank: 4, usual: none}, {name: "AS path", rank: 3, shorten: cutWords, least: map[int]int{5: 30}},
}

// routes has a line for each next hop of each path.
func (s *Shell) routes(l []*bird.Route) {
	rows := make([][]string, 0, len(l))
	for _, x := range l {
		prefix := "  " + x.Prefix
		if x.Active {
			prefix = s.paint(green, "*") + " " + x.Prefix
		}
		hops := x.NextHops
		if x.Type != "unicast" || len(hops) == 0 {
			hops = []string{x.Type}
		}
		for _, h := range hops {
			gateway, device := hop(h)
			rows = append(rows, []string{prefix, x.Protocol, gateway, cmp.Or(device, none), cmp.Or(age(x.Age), none), cmp.Or(s.validity(x.RPKI), none), cmp.Or(x.ASPath, none)})
		}
	}
	s.list(routeFields, rows)
}

// hop splits a next hop, such as "192.0.2.1 on eth0 weight 2" or "dev wg0", into its
// address and interface. Link-local addresses mean nothing without their interface.
func hop(text string) (gateway, device string) {
	rest, direct := strings.CutPrefix(text, "dev ")
	if direct {
		gateway = "direct"
	} else {
		gateway, rest, _ = strings.Cut(text, " on ")
	}
	device, more, _ := strings.Cut(rest, " ")
	if a, err := netip.ParseAddr(gateway); err == nil && a.Is6() && a.IsLinkLocalUnicast() && a.Zone() == "" && device != "" {
		gateway += "%" + device
	}
	if more != "" && more != "weight 1" { // which BIRD adds to all equal paths
		gateway += " " + more
	}
	return gateway, device
}

func showRouteSummary(s *Shell, ctx context.Context) error {
	x, err := client.Get[bird.Summary](ctx, s.Client, "/v1/routes/summary", nil)
	if err != nil {
		return err
	}
	return s.show(x, func() {
		s.printf("Memory of the routing daemon: %s\n\n", mebibytes(int64(x.Memory)))
		s.sorted([]field{instance, {name: "Family"}, {name: "Destinations", right: true}, {name: "Routes", right: true}, {name: "In the kernel", right: true}}, each(x.Tables, func(t *bird.Table) []string {
			return []string{cmp.Or(t.Instance, vrf.Default), t.Family, count(t.Networks), count(t.Routes), count(t.Installed)}
		}))
	})
}

// instanceData sums up a routing instance.
type instanceData struct {
	Name        string   `json:"name"`
	Interfaces  []string `json:"interfaces"`
	Sessions    int      `json:"bgp_sessions"`
	Established int      `json:"bgp_established"`
	IPv4        uint64   `json:"inet_destinations"`
	IPv6        uint64   `json:"inet6_destinations"`
}

func showInstances(s *Shell, ctx context.Context) error {
	summary, err := client.Get[bird.Summary](ctx, s.Client, "/v1/routes/summary", nil)
	if err != nil {
		return err
	}
	interfaces, err := client.Get[[]api.Interface](ctx, s.Client, "/v1/interfaces", nil)
	if err != nil {
		return err
	}
	sessions, err := s.sessions(ctx)
	if err != nil {
		return err
	}
	l := []*instanceData{}
	find := func(name string) *instanceData {
		name = cmp.Or(name, vrf.Default)
		for _, i := range l {
			if i.Name == name {
				return i
			}
		}
		l = append(l, &instanceData{Name: name, Interfaces: []string{}})
		return l[len(l)-1]
	}
	find("")
	for _, t := range summary.Tables {
		switch t.Family {
		case "inet":
			find(t.Instance).IPv4 = t.Networks
		case "inet6":
			find(t.Instance).IPv6 = t.Networks
		}
	}
	for _, i := range interfaces {
		x := find(i.Instance)
		x.Interfaces = append(x.Interfaces, i.Name)
	}
	for _, b := range sessions {
		x := find(b.Instance)
		x.Sessions++
		if b.State == established {
			x.Established++
		}
	}
	return s.show(l, func() {
		s.sorted([]field{{name: "Instance"}, {name: "BGP", right: true}, {name: "IPv4 routes", right: true}, {name: "IPv6 routes", right: true},
			{name: "Interfaces", rank: 1, shorten: cutWords}}, each(l, func(i *instanceData) []string {
			return []string{i.Name, fmt.Sprintf("%d/%d", i.Established, i.Sessions), count(i.IPv4), count(i.IPv6), cmp.Or(strings.Join(i.Interfaces, " "), none)}
		}))
	})
}

func showNeighbors(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]netif.Neighbor](ctx, s.Client, "/v1/neighbors", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.sorted([]field{{name: "Address"}, {name: "Interface"}, instance, {name: "State"}, {name: "MAC address"}}, each(l, func(n netif.Neighbor) []string {
			return []string{n.Address.String(), n.Interface, cmp.Or(n.Instance, vrf.Default), cmp.Or(n.State, none), cmp.Or(n.MAC, none)}
		}))
	})
}

var hostOptions = options{{name: "interface", value: "<interface>", help: "Only on this interface, or all of it without an address", dynamic: func(s *Shell, ctx context.Context, _ []string) []config.Candidate {
	return slices.DeleteFunc(completeInterface(s, ctx, nil), func(c config.Candidate) bool { return c.Word == "detail" })
}}, instanceOption}

func clearNeighbors(s *Shell, ctx context.Context, args []string) error {
	o, l, err := hostOptions.parse(args, 1)
	if err != nil {
		return err
	}
	q := netif.NeighborQuery{Interface: o["interface"], Instance: o["instance"]}
	if len(l) > 0 {
		if q.Address, err = netip.ParseAddr(l[0]); err != nil {
			return fmt.Errorf("%s is not an address", l[0])
		}
	} else if q.Interface == "" {
		return errors.New("usage: clear neighbors [<address>] [interface <interface>] [instance <instance>]")
	}
	r, err := client.Post[api.ClearNeighborsResult](ctx, s.Client, "/v1/neighbors/clear", q)
	if err != nil {
		return err
	}
	s.printf("Neighbors cleared: %d\n", r.Cleared)
	return nil
}

func completeHost(s *Shell, ctx context.Context, args []string) (out []config.Candidate) {
	if len(args) > 0 {
		return nil
	}
	l, _ := client.Get[[]netif.Neighbor](ctx, s.Client, "/v1/neighbors", nil)
	for _, n := range l {
		if n.State != netif.Permanent {
			out = append(out, config.Candidate{Word: n.Address.String(), Help: strings.Join(strings.Fields(n.Interface+" "+n.MAC+" "+n.Instance), ", ")})
		}
	}
	return out
}

func showMACs(s *Shell, ctx context.Context, args []string) error {
	q := url.Values{}
	switch {
	case len(args) > 1:
		return errors.New("usage: show mac-addresses [<interface|MAC address>]")
	case len(args) == 1 && strings.Contains(args[0], ":"):
		q.Set("mac", args[0])
	case len(args) == 1:
		q.Set("interface", args[0])
	}
	l, err := client.Get[[]netif.LearnedMAC](ctx, s.Client, "/v1/mac-addresses", q)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.sorted([]field{{name: "MAC address"}, {name: "Interface"}, {name: "Bridge", rank: 1}, {name: "Remote address"}}, each(l, func(m netif.LearnedMAC) []string {
			remote := none
			if m.Remote.IsValid() {
				remote = m.Remote.String()
			}
			return []string{m.MAC, m.Interface, cmp.Or(m.Bridge, none), remote}
		}))
	})
}

func showAdvertisements(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]bird.Advertisement](ctx, s.Client, "/v1/router-advertisements", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.sorted([]field{{name: "Interface"}, {name: "Default router for", right: true}, {name: "Last sent", right: true}, {name: "Next in", right: true}}, each(l, func(a bird.Advertisement) []string {
			sent, lifetime := none, none
			if t, err := time.Parse(time.RFC3339, a.Sent); err == nil {
				sent = ago(t)
			}
			if a.Lifetime > 0 {
				lifetime = duration(time.Duration(a.Lifetime) * time.Second)
			}
			return []string{a.Interface, lifetime, sent, duration(time.Duration(a.Next * float64(time.Second)))}
		}))
	})
}

func showDHCP(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]dhcp.Lease](ctx, s.Client, "/v1/dhcp", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.sorted([]field{{name: "Interface"}, instance, {name: "Address"}, {name: "Expires in", rank: 1}, {name: "Gateway", rank: 2}, {name: "Name servers", rank: 3}, {name: "Server", rank: 4}}, each(l, func(x dhcp.Lease) []string {
			gateway, dns := none, []string{}
			for _, r := range x.Routes {
				if r.Destination.Bits() == 0 {
					gateway = r.Gateway.String()
				}
			}
			for _, a := range x.DNS {
				dns = append(dns, a.String())
			}
			return []string{x.Interface, cmp.Or(x.Instance, vrf.Default), x.Address.String(), left(x.Expires), gateway, cmp.Or(strings.Join(dns, " "), none), cmp.Or(x.Server, none)}
		}))
	})
}

func showDHCPRelay(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]dhcprelay.Status](ctx, s.Client, "/v1/dhcp/relay", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.sorted([]field{{name: "Interface"}, instance, {name: "Family"}, {name: "Requests", right: true, rank: 4}, {name: "Replies", right: true, rank: 4}, {name: "Failed", right: true, rank: 5}, {name: "Dropped", right: true, rank: 6},
			{name: "Servers", shorten: cutWords, least: map[int]int{1: oneAddress}}}, each(l, func(x dhcprelay.Status) []string {
			var servers []string
			for _, a := range x.Servers {
				servers = append(servers, a.String())
			}
			return []string{x.Interface, cmp.Or(x.Instance, vrf.Default), x.Family, count(x.Requests), count(x.Replies), count(x.Failed), count(x.Dropped), strings.Join(servers, " ")}
		}))
	})
}

func showServices(s *Shell, ctx context.Context, args []string) error {
	if len(args) > 1 {
		return errors.New("usage: show system services [<service>]")
	}
	l, err := client.Get[[]health.Service](ctx, s.Client, "/v1/services", nil)
	if err != nil {
		return err
	}
	if len(args) == 1 {
		i := slices.IndexFunc(l, func(x health.Service) bool { return x.Name == args[0] })
		if i < 0 {
			return fmt.Errorf("%w: %q", health.ErrUnknown, args[0])
		}
		return showService(s, ctx, l[i])
	}
	return s.show(l, func() {
		s.sorted(serviceFields, each(l, func(x health.Service) []string {
			user, pid, memory, swapped, used := none, none, none, none, none
			if !x.Part { // what others use is not known
				user, pid, memory, swapped, used = cmp.Or(x.User, none), strconv.Itoa(x.PID), mebibytes(x.Memory), mebibytes(x.Swapped), fmt.Sprintf("%.1fs", x.CPU)
			}
			if x.PID == 0 {
				pid = none
			}
			state, uptime := s.serviceState(x), serviceUptime(x)
			if !x.Healthy {
				state, uptime = s.paint(red, "failed"), none
			}
			return []string{x.Name, state, uptime, count(uint64(x.Restarts)), memory, swapped, used, user, pid}
		}))
	})
}

// serviceFields are the columns of the list of services. Why one has failed is in its details.
var serviceFields = []field{
	{name: "Service"}, {name: "State"}, {name: "Uptime", right: true, rank: 2}, {name: "Restarts", right: true, rank: 4}, {name: "Memory", right: true, rank: 4},
	{name: "Swapped", right: true, rank: 6}, {name: "CPU time", right: true, rank: 7}, {name: "User", rank: 5}, {name: "PID", right: true, rank: 5},
}

func (s *Shell) serviceState(x health.Service) string {
	switch {
	case !x.Healthy:
		return s.paint(red, cmp.Or(x.Problem, "not running"))
	case x.Idle:
		return "done"
	}
	return s.paint(green, "healthy")
}

func serviceUptime(x health.Service) string {
	return duration(time.Duration(x.Uptime) * time.Second)
}

func showService(s *Shell, ctx context.Context, x health.Service) error {
	q := url.Values{"limit": {"10"}}
	if x.Part {
		q.Set("source", logs.Axion)
		q.Set("match", "part="+regexp.QuoteMeta(x.Name)+"( |$)")
	} else {
		q.Set("source", x.Name)
	}
	l, err := client.Get[[]logs.Entry](ctx, s.Client, "/v1/logs", q)
	if err != nil {
		return err
	}
	return s.show(struct {
		health.Service
		Log []logs.Entry `json:"log"`
	}{x, l}, func() {
		s.title(x.Name, "")
		facts := [][2]string{{"State", s.serviceState(x)}, {"Description", x.Help}, {"Uptime", serviceUptime(x)}, {"A restart interrupts", cmp.Or(x.Interrupts, "nothing")}}
		if !x.Part {
			facts = append(facts, [][2]string{{"PID", strconv.Itoa(x.PID)}, {"User", cmp.Or(x.User, none)}, {"Memory", mebibytes(x.Memory)}, {"Swapped", mebibytes(x.Swapped)}}...)
			if l := x.Limit; l != nil {
				facts = append(facts, [2]string{"Memory limit", fmt.Sprintf("%s, %.0f%% used", mebibytes(l.Max), l.Percent())}, [2]string{"Ended by the kernel", strconv.FormatInt(l.Ends, 10)})
			}
			facts = append(facts, [2]string{"CPU time", fmt.Sprintf("%.1fs", x.CPU)})
		}
		s.facts(append(facts, [2]string{"Restarts", strconv.Itoa(x.Restarts)}, [2]string{"Last error", x.LastError}))
		s.printf("\n")
		for _, e := range l {
			s.logLine(e)
		}
	})
}

func completeService(s *Shell, ctx context.Context, args []string) (out []config.Candidate) {
	if len(args) > 0 {
		return nil
	}
	l, err := client.Get[[]health.Service](ctx, s.Client, "/v1/services", nil)
	if err != nil {
		return nil
	}
	for _, x := range l {
		out = append(out, config.Candidate{Word: x.Name, Help: x.Help})
	}
	return out
}

func restartService(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: request system service restart <service>")
	}
	l, err := client.Get[[]health.Service](ctx, s.Client, "/v1/services", nil)
	if err != nil {
		return err
	}
	question := fmt.Sprintf("Restart %s?", args[0])
	for _, x := range l {
		if x.Name == args[0] && x.Interrupts != "" {
			question = fmt.Sprintf("Restart %s? This interrupts %s.", args[0], x.Interrupts)
		}
	}
	return s.confirmed(ctx, question, "/v1/services/"+url.PathEscape(args[0])+"/restart")
}

func showNAT(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]nat.Rule](ctx, s.Client, "/v1/nat/rules", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.tracked(ctx)
		s.list([]field{{name: "Direction"}, {name: "Rule"}, {name: "Connections", right: true}}, each(l, func(r nat.Rule) []string {
			return []string{r.Direction, r.Name, count(r.Connections)}
		}))
	})
}

// translationFields are the columns of translated connections. Most networks only replace
// sources, or only destinations.
var translationFields = []field{
	{name: "Protocol"}, {name: "Source"}, {name: "Destination"}, {name: "State"}, {name: "New source", usual: none}, {name: "New destination", usual: none}, {name: "Expires in", right: true, rank: 2},
}

func showTranslations(s *Shell, ctx context.Context, args []string) error {
	if len(args) > 1 {
		return errors.New("usage: show nat translations [<address|prefix>]")
	}
	q := url.Values{}
	if len(args) > 0 {
		q.Set("address", args[0])
	}
	x, err := client.Get[api.Translations](ctx, s.Client, "/v1/nat/translations", q)
	if err != nil {
		return err
	}
	return s.show(x, func() {
		s.sorted(translationFields, each(x.Translations, func(t nat.Translation) []string {
			source, destination := none, none
			if t.NewSource != nil {
				source = t.NewSource.String()
			}
			if t.NewDestination != nil {
				destination = t.NewDestination.String()
			}
			return []string{t.Protocol, t.Source.String(), t.Destination.String(), cmp.Or(t.State, none), source, destination, duration(time.Duration(t.Expires) * time.Second)}
		}))
		if x.Truncated {
			s.printf("Only %s translations are shown.\n", count(uint64(len(x.Translations))))
		}
	})
}

// tracked shows above a list how full the connection table is.
func (s *Shell) tracked(ctx context.Context) {
	if i, err := client.Get[api.Info](ctx, s.Client, "/v1/system", nil); err == nil && i.ConnectionsMax > 0 {
		s.printf("Tracked connections: %s of %s\n\n", count(uint64(i.Connections)), count(uint64(i.ConnectionsMax)))
	}
}

// showText prints an answer as it is.
func showText(path string) func(*Shell, context.Context) error {
	return func(s *Shell, ctx context.Context) error {
		return s.Client.Do(ctx, "GET", path, nil, nil, s.Out)
	}
}

func completeCard(s *Shell, ctx context.Context, args []string) (out []config.Candidate) {
	if len(args) > 0 {
		return nil
	}
	l, _ := client.Get[[]api.Interface](ctx, s.Client, "/v1/interfaces", nil) // only a convenience
	for _, i := range l {
		out = append(out, config.Candidate{Word: i.Name, Help: i.Description})
	}
	return out
}

// moduleFields are the columns of the list of modules.
var moduleFields = []field{
	{name: "Interface"}, {name: "State"}, {name: "Type"}, {name: "Vendor", rank: 2}, {name: "Part", rank: 1}, {name: "Received", right: true, rank: 3}, {name: "Transmitted", right: true, rank: 3},
	{name: "Temperature", right: true, rank: 4}, {name: "Wavelength", right: true, rank: 5}, {name: "Serial number", rank: 6},
}

// modules has the worst state of all readings, and the power of each lane.
func (s *Shell) modules(l []netif.Pluggable) {
	s.sorted(moduleFields, each(l, func(o netif.Pluggable) []string {
		temperature, wavelength := none, none
		if o.Temperature != nil {
			temperature = fmt.Sprintf("%.4g °C", o.Temperature.Value)
		}
		if o.Wavelength > 0 {
			wavelength = fmt.Sprintf("%g nm", o.Wavelength)
		}
		received, transmitted := "", ""
		for _, x := range o.Lanes {
			received, transmitted = received+fmt.Sprintf("%.4g ", x.RxPower.Value), transmitted+fmt.Sprintf("%.4g ", x.TxPower.Value)
		}
		if received == "" {
			received, transmitted = none, none
		} else {
			received, transmitted = received+"dBm", transmitted+"dBm"
		}
		return []string{o.Interface, s.moduleState(o), cmp.Or(o.Type, none), cmp.Or(o.Vendor, none), cmp.Or(o.Part, none), received, transmitted, temperature, wavelength, cmp.Or(o.Serial, none)}
	}))
}

// moduleState is the worst state of all readings of a module.
func (s *Shell) moduleState(o netif.Pluggable) string {
	var all []netif.Reading
	for _, r := range []*netif.Reading{o.Temperature, o.Voltage} {
		if r != nil {
			all = append(all, *r)
		}
	}
	for _, x := range o.Lanes {
		all = append(all, x.RxPower, x.TxPower, x.Bias)
	}
	states := []string{"ok", "warning", "alarm"}
	worst := -1
	for _, r := range all {
		worst = max(worst, slices.Index(states, r.State()))
	}
	if worst < 0 {
		return none
	}
	return s.reading(states[worst])
}

// reading paints the state of a reading.
func (s *Shell) reading(state string) string {
	return s.paint(map[string]string{"ok": green, "warning": yellow, "alarm": red}[state], state)
}

// showPluggables lists the modules of all interfaces, or has the readings of one if there is
// a name.
func showPluggables(s *Shell, ctx context.Context, name string) error {
	l, err := client.Get[[]netif.Pluggable](ctx, s.Client, "/v1/pluggables", url.Values{"interface": {name}})
	if err != nil {
		return err
	}
	return s.show(l, func() {
		if name == "" {
			s.modules(l)
			return
		}
		for _, o := range l {
			s.title(o.Interface, "")
			wavelength := ""
			if o.Wavelength > 0 {
				wavelength = fmt.Sprintf("%g nm", o.Wavelength)
			}
			s.facts([][2]string{{"State", s.moduleState(o)}, {"Type", o.Type}, {"Vendor", o.Vendor}, {"Part", o.Part}, {"Serial number", o.Serial}, {"Wavelength", wavelength}, {"Read", ago(o.ReadAt)}})
			var rows [][]string
			reading := func(name, unit string, r netif.Reading) {
				warning, alarm := none, none
				if m := r.Limits; m != nil {
					warning, alarm = fmt.Sprintf("%.4g to %.4g", m.LowWarning, m.HighWarning), fmt.Sprintf("%.4g to %.4g", m.LowAlarm, m.HighAlarm)
				}
				rows = append(rows, []string{"  " + name, s.reading(r.State()), fmt.Sprintf("%.4g %s", r.Value, unit), warning, alarm})
			}
			if o.Temperature != nil {
				reading("Temperature", "°C", *o.Temperature)
			}
			if o.Voltage != nil {
				reading("Voltage", "V", *o.Voltage)
			}
			for i, x := range o.Lanes {
				lane := ""
				if len(o.Lanes) > 1 {
					lane = fmt.Sprintf(" %d", i+1)
				}
				reading("Received power"+lane, "dBm", x.RxPower)
				reading("Transmitted power"+lane, "dBm", x.TxPower)
				reading("Laser bias"+lane, "mA", x.Bias)
			}
			if len(rows) > 0 {
				s.list([]field{{name: "  Reading"}, {name: "State"}, {name: "Value", right: true}, {name: "Warning outside"}, {name: "Alarm outside"}}, rows)
			}
		}
		if len(l) == 0 {
			s.printf("None.\n")
		}
	})
}

var logOptions = options{
	{name: "last", value: "<count>", help: "Number of messages (default: 200)"},
	{name: "source", value: "<source>", help: "Only messages from kernel, firewall, bird, axion, ...",
		dynamic: func(*Shell, context.Context, []string) (out []config.Candidate) {
			for _, x := range [][2]string{{logs.Kernel, "Kernel"}, {logs.Firewall, "Packets logged by the firewall"}, {logs.Bird, "Routing daemon"}, {logs.Axion, "Management daemon"}, {"<source>", "Another program"}} {
				out = append(out, config.Candidate{Word: x[0], Help: x[1]})
			}
			return out
		}},
	{name: "level", value: "<level>", help: "This level and more severe ones", choices: logs.LevelNames},
	{name: "since", value: "<duration|time>", help: "Such as 10m or 2026-01-31T12:00:00Z"},
	{name: "match", value: "<pattern>", help: "Regular expression"},
}

func logQuery(args []string, def string) (url.Values, error) {
	o, _, err := logOptions.parse(args, 0)
	if err != nil {
		return nil, err
	}
	q := url.Values{"limit": {cmp.Or(o["last"], def)}}
	for _, name := range []string{"source", "level", "since", "match"} {
		if v := o[name]; v != "" {
			q.Set(name, v)
		}
	}
	return q, nil
}

// logTime is in UTC and looks like what "since" accepts, so that it can be copied.
const logTime = "2006-01-02T15:04:05.000Z"

func (s *Shell) logLine(e logs.Entry) {
	color := map[bool]string{true: red, false: ""}[e.Level <= logs.Error]
	switch e.Level {
	case logs.Warning:
		color = yellow
	case logs.Debug:
		color = dim
	}
	level := fmt.Sprintf("%-7s", e.Level)
	if color != "" {
		level = s.paint(color, level)
	}
	s.printf("%s %s %s %s\n", s.paint(dim, e.Time.UTC().Format(logTime)), level, s.paint(cyan, fmt.Sprintf("%-8s", e.Source)), e.Message)
}

func showLog(s *Shell, ctx context.Context, args []string) error {
	q, err := logQuery(args, "200")
	if err != nil {
		return err
	}
	l, err := client.Get[[]logs.Entry](ctx, s.Client, "/v1/logs", q)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		for _, e := range l {
			s.logLine(e)
		}
	})
}

func monitorLog(s *Shell, ctx context.Context, args []string) error {
	q, err := logQuery(args, "10")
	if err != nil {
		return err
	}
	q.Set("follow", "1")
	s.endless()
	return client.Stream(ctx, s.Client, "GET", "/v1/logs", q, nil, func(e logs.Entry) error {
		return s.show(e, func() { s.logLine(e) })
	})
}
