package bird

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Page is a part of the routes that a query selects, ordered by prefix.
type Page struct {
	Routes []*Route `json:"routes"`
	// Truncated is set if there are more routes behind these. RouteQuery.After
	// with the prefix of the last one continues.
	Truncated bool `json:"truncated"`
	// Total is how many routes there are on all pages.
	Total int `json:"total"`
}

// These are how many routes are read at once. A filter looks at all routes again in each
// step, so fewer steps are worth the memory.
const (
	part         = 2000
	filteredPart = 10000
)

// walk reads routes in the order of their prefixes.
//
// BIRD must never be asked for a whole table: it writes the text for all routes into
// its memory, in its own order, also if nobody reads it, and answers nobody else
// meanwhile. Counting is quick. So a walk counts what is inside of a prefix, and goes to
// a smaller one until there is little enough to be read.
type walk struct {
	d       Daemon
	options string       // of "show route", behind the prefix
	where   string       // a filter, or empty
	inside  netip.Prefix // valid if only routes inside of it are wanted
	total   bool         // is all that is wanted
	after   netip.Prefix
	limit   int
	page    *Page
}

// comparePrefixes puts a network in front of those inside of it.
func comparePrefixes(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

// family adds the routes of a family to the page.
func (w *walk) family(ctx context.Context, v4 bool) error {
	all := netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	if v4 {
		all = netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	}
	if w.inside.IsValid() {
		all = w.inside
	}
	n, err := w.count(ctx, all)
	if err != nil {
		return err
	}
	w.page.Total += n
	if w.total {
		return nil
	}
	if w.page.Truncated {
		return nil // even if there was room, since the next page begins with what did not fit
	}
	if w.after.IsValid() && w.after.Addr().Is4() != v4 {
		if v4 {
			return nil // IPv4 comes first, and has been shown
		}
		w.after = netip.Prefix{}
	}
	if w.after.IsValid() && last(all).Less(w.after.Addr()) {
		return nil
	}
	return w.in(ctx, all, n)
}

// visit counts the routes inside of a prefix and adds them.
func (w *walk) visit(ctx context.Context, p netip.Prefix) error {
	if w.page.Truncated || w.after.IsValid() && last(p).Less(w.after.Addr()) {
		return nil
	}
	n, err := w.count(ctx, p)
	if err != nil {
		return err
	}
	return w.in(ctx, p, n)
}

// in adds the n routes inside of a prefix.
func (w *walk) in(ctx context.Context, p netip.Prefix, n int) error {
	switch {
	case n == 0:
		return nil
	case len(w.page.Routes) >= w.limit:
		w.page.Truncated = true
		return nil
	case n <= part, n <= filteredPart && w.where != "", p.IsSingleIP():
		return w.read(ctx, inside(p))
	}
	// Go to where the page starts, in steps that depend on how many there are.
	start := p.Addr()
	if w.after.IsValid() && start.Less(w.after.Addr()) {
		start = w.after.Addr()
	}
	steps := bits.Len(uint((n - 1) / part))
	c := netip.PrefixFrom(start, min(p.Bits()+steps, start.BitLen())).Masked()
	if !w.after.IsValid() || !c.Addr().Less(w.after.Addr()) {
		// Larger networks that start there come first.
		if err := w.read(ctx, "in "+p.String()+" ", fmt.Sprintf("net.ip = %s && net.len < %d", c.Addr(), c.Bits())); err != nil {
			return err
		}
	}
	if err := w.visit(ctx, c); err != nil {
		return err
	}
	// Then to what is behind it, in blocks that get larger.
	for ; c.Bits() > p.Bits(); c = netip.PrefixFrom(c.Addr(), c.Bits()-1).Masked() {
		if low, high := halves(netip.PrefixFrom(c.Addr(), c.Bits()-1).Masked()); c == low {
			if err := w.visit(ctx, high); err != nil {
				return err
			}
		}
	}
	return nil
}

// read adds routes to the page. All paths to a prefix are on the same page, so that
// the next one can start behind it.
func (w *walk) read(ctx context.Context, which string, filters ...string) error {
	l, err := w.d.read(ctx, "show route "+which+"all"+w.options+where(append(filters, w.where)...))
	if err != nil {
		return err
	}
	type route struct {
		prefix netip.Prefix
		*Route
	}
	sorted := make([]route, len(l))
	for i, r := range l {
		p, _ := netip.ParsePrefix(r.Prefix)
		sorted[i] = route{p, r}
	}
	slices.SortStableFunc(sorted, func(a, b route) int { return comparePrefixes(a.prefix, b.prefix) }) // the best path stays the first
	for i := 0; i < len(sorted); {
		end := i + 1
		for end < len(sorted) && sorted[end].prefix == sorted[i].prefix {
			end++
		}
		if !w.after.IsValid() || comparePrefixes(sorted[i].prefix, w.after) > 0 {
			if have := len(w.page.Routes); have > 0 && have+end-i > w.limit {
				w.page.Truncated = true
				break
			}
			for _, r := range sorted[i:end] {
				w.page.Routes = append(w.page.Routes, r.Route)
			}
		}
		i = end
	}
	return nil
}

var countLine = regexp.MustCompile(`^(\d+) of \d+ routes`)

// count returns how many routes are inside of a prefix.
func (w *walk) count(ctx context.Context, p netip.Prefix) (n int, err error) {
	err = w.d.command(ctx, "show route "+inside(p)+strings.TrimPrefix(w.options, " ")+where(w.where)+" count", func(l line) bool {
		if m := countLine.FindStringSubmatch(l.text); m != nil {
			n, _ = strconv.Atoi(m[1])
		}
		return true
	})
	return n, found(err)
}

// where is the option for filters, of which all have to match.
func where(filters ...string) string {
	filters = slices.DeleteFunc(filters, func(s string) bool { return s == "" })
	if len(filters) == 0 {
		return ""
	}
	return " where (" + strings.Join(filters, ") && (") + ")"
}

// found forgives if there is nothing.
func found(err error) error {
	if e := (*Error)(nil); errors.As(err, &e) && e.Code == codeNotFound {
		return nil
	}
	return err
}

// inside is the option for routes inside of a prefix. IPv6 addresses that stand for IPv4
// ones (::ffff:0:0/96) are not inside of ::/0 for BIRD.
func inside(p netip.Prefix) string {
	if p.Bits() == 0 {
		return ""
	}
	return "in " + p.String() + " "
}

// halves divides a prefix.
func halves(p netip.Prefix) (low, high netip.Prefix) {
	b := p.Addr().AsSlice()
	b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	a, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(p.Addr(), p.Bits()+1), netip.PrefixFrom(a, p.Bits()+1)
}

// last returns the last address of a prefix.
func last(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// pages reads the routes of a query that is not for a single destination.
func (d Daemon) pages(ctx context.Context, q RouteQuery, protocol string, families []bool, options string) (Page, error) {
	w := &walk{d: d, total: q.Count, limit: cmp.Or(q.Limit, math.MaxInt), page: &Page{Routes: []*Route{}}}
	if q.After != "" {
		p, err := netip.ParsePrefix(q.After)
		if err != nil {
			return Page{}, queryError("%q is not a prefix", q.After)
		}
		w.after = p.Masked()
		if !slices.Contains(families, false) && !p.Addr().Is4() || !slices.Contains(families, true) && p.Addr().Is4() {
			return Page{}, queryError("%s is not in family %s", q.After, q.Family)
		}
	}
	if q.For != "" {
		p, _ := netip.ParsePrefix(q.For)
		w.inside = p.Masked()
	}
	for _, v4 := range families {
		var err error
		if w.where, err = q.where(v4); err != nil {
			return Page{}, err
		}
		w.options = options + d.source(q, protocol, v4)
		if err := w.family(ctx, v4); err != nil {
			if err = missing(q, err); err != nil {
				return Page{}, err
			}
		}
	}
	return *w.page, nil
}

// maxFiltered limits how many filtered prefixes are passed one by one. Neighbors decide
// how many there are, and each takes a walk through the index of the table. The question
// for all of them at once takes longer, and BIRD answers nobody else meanwhile.
const maxFiltered = 8

// behindFiltered looks for a less specific match if all routes to the best one have been
// rejected and are only kept: BIRD finds nothing then, but packets take the next one. ok
// means that there are routes to next.
func (d Daemon) behindFiltered(ctx context.Context, q RouteQuery, addr netip.Addr) (next string, ok bool, err error) {
	table := d.source(RouteQuery{Instance: q.Instance, Table: q.Table}, "", addr.Is4())
	next = "for " + addr.String()
	for range maxFiltered + 1 {
		if l, err := d.read(ctx, "show route "+next+" all"+table); err != nil || len(l) > 0 {
			return next, len(l) > 0, err
		}
		l, err := d.read(ctx, "show route "+next+" all filtered"+table)
		if err != nil || len(l) == 0 {
			return "", false, err
		}
		p, err := netip.ParsePrefix(l[0].Prefix)
		if err != nil || p.Bits() == 0 {
			return "", false, err
		}
		next = "for " + netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked().String()
	}
	// Slower, but once: all prefixes around the address.
	l, err := d.read(ctx, "show route all"+table+where(addr.String()+" ~ net"))
	best := netip.Prefix{}
	for _, r := range l {
		if p, err := netip.ParsePrefix(r.Prefix); err == nil && (!best.IsValid() || p.Bits() > best.Bits()) {
			best = p
		}
	}
	return best.String(), best.IsValid(), err
}

// source is the table of a query.
func (d Daemon) source(q RouteQuery, protocol string, v4 bool) string {
	switch {
	case q.Table != "":
		return " table " + q.Table
	case q.View == Received && v4:
		return " import table " + protocol + ".ipv4"
	case q.View == Received:
		return " import table " + protocol + ".ipv6"
	}
	return " table " + TableName(q.Instance, v4)
}

// missing forgives if a neighbor does not have a family.
func missing(q RouteQuery, err error) error {
	e := (*Error)(nil)
	switch {
	case !errors.As(err, &e):
	case q.View == Received && strings.HasPrefix(e.Text, "No import table"):
		return ErrNotKept
	case q.View == Received && strings.HasPrefix(e.Text, "Channel "), q.View == Advertised && strings.Contains(e.Text, "No export channel"):
		return nil
	}
	return err
}
