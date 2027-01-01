package firewall

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/schema"
)

// dscpCodes are the usual names. nft does not know all of them.
var dscpCodes = map[string]int{
	"cs0": 0, "le": 1, "cs1": 8, "cs2": 16, "cs3": 24, "cs4": 32, "cs5": 40, "cs6": 48, "cs7": 56,
	"af11": 10, "af12": 12, "af13": 14, "af21": 18, "af22": 20, "af23": 22,
	"af31": 26, "af32": 28, "af33": 30, "af41": 34, "af42": 36, "af43": 38,
	"va": 44, "ef": 46,
}

// DSCP is a mark by its name.
var DSCP = schema.Enum(slices.Sorted(maps.Keys(dscpCodes))...)

// Codes are the numbers of marks.
func Codes(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = strconv.Itoa(dscpCodes[n])
	}
	return out
}

// dscpField stands for the field in rules whose address family is not known yet. Names in
// the configuration cannot have this character.
const dscpField = "%dscp"

func inFamily(rule string, v4 bool) string {
	if v4 {
		return strings.ReplaceAll(rule, dscpField, "ip dscp")
	}
	return strings.ReplaceAll(rule, dscpField, "ip6 dscp")
}

func marks(filter *config.Node) bool {
	return slices.ContainsFunc(filter.Entries("term"), func(t *config.Node) bool { return t.Get("then").Has("dscp") })
}

// routingTraffic gives BGP and BFD of the router their mark back, whatever a filter says.
// On a full line, sessions would end otherwise.
const routingTraffic = `	chain routing_traffic {
		type filter hook output priority filter + 10; policy accept;
		tcp sport 179 ip dscp set cs6
		tcp dport 179 ip dscp set cs6
		tcp sport 179 ip6 dscp set cs6
		tcp dport 179 ip6 dscp set cs6
		udp dport { 3784, 3785, 4784 } ip dscp set cs6
		udp dport { 3784, 3785, 4784 } ip6 dscp set cs6
	}
`
