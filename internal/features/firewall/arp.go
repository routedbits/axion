package firewall

import (
	"context"
	"fmt"
	"strings"

	"github.com/routedbits/axion/internal/config"
)

// arpRate is the number of packets per second, see renderARP. It is high, as requests for all
// hosts of a large network arrive here, and those for the router must not get lost among them.
const arpRate = 10000

// queryRate is the number of ARP requests per second that the router sends into a network for
// addresses that it has not heard of. Ten times as many are possible at once: after a start,
// all hosts of a large network may be needed.
const queryRate = 100

// Names of the counters in the protection of the control plane.
const (
	arpTerm   = "arp"
	queryTerm = "arp-for-unknown-hosts"
)

// renderARP limits the ARP packets that come to the router, and those that it sends because
// somebody scans its networks. They are not IP, so they have a table of their own. It is
// empty if the protection is turned off.
//
// Each interface has a rate for requests and one for replies, and both once more for what is
// sent to the router only: neighbors that know it already check that it is still there, and a
// flood of broadcasts must not stop that. Other operations mean nothing to the kernel, and as
// the sender chooses them, they could fill the set.
//
// Hosts that have sent anything with ARP are known for a while, and requests for them are not
// limited. Most ask for their router before anybody looks for them. They stay known when the
// rules change or the daemon starts again. The router also announces its own addresses, with
// requests for them, and nothing must stop that.
//
// If a set is full, packets pass, but hosts that are not in it yet count as unknown.
func renderARP(root *config.Node) string {
	cp := root.Get("firewall", ControlPlane)
	if cp.Has("disable") {
		return ""
	}
	rate := cp.Int("arp-query-rate", queryRate)
	return fmt.Sprintf(`	counter %[1]s { }
	counter %[3]s { }
	set kinds { typeof iif . meta pkttype . arp operation; size 8192; flags dynamic,timeout; timeout 10s; }
	set hosts { typeof iif . arp saddr ip; size 16384; flags dynamic,timeout; timeout 6h; }
	set own { typeof oif . arp saddr ip; size 8192; flags dynamic,timeout; timeout 10s; }
	set networks { typeof oif; size 8192; flags dynamic,timeout; timeout 10s; }
	chain control_plane {
		type filter hook input priority filter; policy accept;
		arp operation != { request, reply } drop
		update @kinds { iif . meta pkttype . arp operation limit rate over %[2]d/second burst %[2]d packets } counter name %[1]s drop
		update @hosts { iif . arp saddr ip }
	}
	chain queries {
		type filter hook output priority filter; policy accept;
		arp operation != request accept
		update @own { oif . arp saddr ip }
		oif . arp daddr ip @own accept
		oif . arp daddr ip @hosts accept
		update @networks { oif limit rate over %[4]d/second burst %[5]d packets } counter name %[3]s drop
	}
`, counterName(ControlPlane, arpTerm), arpRate, counterName(ControlPlane, queryTerm), rate, 10*rate)
}

// checkARP is a dry run of applyARP.
func (f *Feature) checkARP(ctx context.Context, root *config.Node) error {
	text := renderARP(root)
	if text == "" {
		return nil
	}
	if err := f.arp.Check(ctx, text); err != nil && !f.without(err) {
		return err
	}
	return nil
}

// without tells whether the kernel cannot load these rules, and that is no error: nobody can
// change the one of a container.
func (f *Feature) without(err error) bool { return f.Container && unsupported(err) }

// applyARP loads these rules, or removes them, and tells whether they are in use.
func (f *Feature) applyARP(ctx context.Context, root *config.Node) (bool, error) {
	if text := renderARP(root); text != "" {
		err := f.arp.Load(ctx, text)
		if err != nil && f.without(err) {
			return false, nil
		}
		return err == nil, err
	}
	used := f.arp.Loaded()
	if err := f.arp.Remove(ctx); err != nil && (used || !f.without(err)) {
		return false, err
	}
	return false, nil
}

// unsupported tells whether the kernel lacks a kind of table. nft only says that there is
// no such file.
func unsupported(err error) bool {
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "no such file") || strings.Contains(s, "not supported")
}
