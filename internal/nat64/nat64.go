// Package nat64 lets IPv6 hosts reach IPv4 ones. Two small programs in the kernel
// translate the headers, see bpf/translate.c, and source NAT of the kernel does the rest.
//
// The daemon creates the interfaces, and the process that has root loads the programs.
package nat64

import (
	"net/netip"
	"time"
)

// The two ends of a virtual cable. What is sent into one arrives at the other, translated.
const (
	Device   = "nat64"    // IPv6
	DeviceV4 = "nat64-v4" // IPv4
)

// Inside are the addresses that clients have between the translation and source NAT. They
// are reserved (RFC 1112), so that no network has them, and never leave the router.
var Inside = netip.MustParsePrefix("240.0.0.0/5")

// WellKnown is the prefix that is the same everywhere (RFC 6052).
var WellKnown = netip.MustParsePrefix("64:ff9b::/96")

// MaxClients is how many can be allowed. An address is used again once all others were. With
// so many, and Patience, that takes more than a week, and the kernel forgets connections
// after five days.
const MaxClients = 100000

const (
	// Idle is for how long a client may be silent (RFC 6146: no less than two hours and
	// four minutes).
	Idle = 2*time.Hour + 4*time.Minute
	// Patience is the same when the table is almost full.
	Patience = 10 * time.Minute
)

// Options are those of the programs.
type Options struct {
	Prefix  netip.Prefix `json:"prefix"`  // of 96 bits
	Clients int          `json:"clients"` // at most
	// Share is how many of them one network of 64 bits can have. Hosts choose addresses in
	// it as they like, so one alone could use up all.
	Share int `json:"share"`
}

// Status is the state of the translation.
type Status struct {
	Clients int `json:"clients"`
	Limit   int `json:"maximum_clients"`
	// Largest is how many of them the largest network has.
	Largest int `json:"largest_network"`
	Share   int `json:"maximum_clients_per_network"`
	// Packets that were dropped by the translation, and why.
	Unsupported uint64 `json:"dropped_unsupported"` // protocols and options that are not translated
	Full        uint64 `json:"dropped_full"`        // from more clients than are allowed
	Crowded     uint64 `json:"dropped_crowded"`     // from more clients of one network than are allowed
	Unknown     uint64 `json:"dropped_unknown"`     // to clients that are not known, or not anymore
}

// Client is an IPv6 host that has sent something.
type Client struct {
	Address netip.Addr `json:"address"`
	// Inside is its address in IPv4 filters, before source NAT.
	Inside netip.Addr `json:"inside_address"`
	Idle   int        `json:"idle_seconds"`
}

// Almost tells whether a limit is almost reached. That is announced in the log, and silent
// clients are forgotten sooner.
func Almost(n, limit int) bool { return limit > 0 && n*100 >= limit*75 }
