// Package dns serves zones with Knot DNS: it checks and keeps their contents, runs one
// process per server and announces addresses for as long as that answers.
package dns

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const (
	// MaxZone is the size of the contents of one zone in bytes.
	MaxZone = 1 << 20
	// maxNames and maxSet are far more than small zones have. The memory that a server may
	// use is a limit as well.
	maxNames = 100_000
	maxSet   = 1000 // records with the same name and type
	// MaxServers on one router. Each of them is a process.
	MaxServers = 8
	// keep is the number of versions of a zone, with the one in use.
	keep = 5
	// maxName leaves room for what else is in the name of a file.
	maxName = 200
)

// maxStored is for all zones with their history, which share a small disk with the
// configuration. Tests change it.
var maxStored int64 = 16 << 20

// Server is a DNS server with its own process, zones and addresses.
type Server struct {
	Name     string
	Instance string // routing instance, "" for the default one
	// Addresses are on interfaces of the router, Service addresses belong to the server.
	Addresses, Service []netip.Addr
	Memory             int // MiB
	ResponseRate       int // answers per second to one address
	Zones              []Zone
}

// Zone is a zone that a server answers for. Its contents are not part of the
// configuration.
type Zone struct {
	Name  string
	Keys  []Key // none: the zone is not signed
	NSEC3 bool
}

// Status is the state of all servers.
type Status struct {
	Servers []ServerStatus `json:"servers"`
	// Unused are contents that no configured zone needs.
	Unused []Stored `json:"unused"`
}

// States of a server.
const (
	Answering = "answering"
	Starting  = "starting"
	Waiting   = "waiting" // for contents, or the clock
	Failed    = "failed"
)

// ServerStatus is the state of one server.
type ServerStatus struct {
	Name     string    `json:"name"`
	Instance string    `json:"instance,omitempty"`
	State    string    `json:"state"`
	Since    time.Time `json:"since"`
	Problem  string    `json:"problem,omitempty"`
	// Announced tells whether the service addresses are in place.
	Announced        bool         `json:"announced"`
	Addresses        []netip.Addr `json:"addresses"`
	ServiceAddresses []netip.Addr `json:"service_addresses"`
	Failures         int          `json:"failures"` // since the daemon has started
	Zones            []ZoneStatus `json:"zones"`
}

// ZoneStatus is the state of a zone on one server.
type ZoneStatus struct {
	Name string `json:"name"`
	// Contents are missing until somebody has sent them.
	Contents *Version `json:"contents,omitempty"`
	// Loaded tells whether the server answers with these contents.
	Loaded  bool   `json:"loaded"`
	Problem string `json:"problem,omitempty"`
	Signed  bool   `json:"signed"`
	// SignaturesUntil is when the first of them expires.
	SignaturesUntil time.Time   `json:"signatures_until,omitzero"`
	Keys            []KeyStatus `json:"keys,omitempty"`
}

// KeyStatus describes a signing key without its secret.
type KeyStatus struct {
	Name      string `json:"name"`
	Role      string `json:"role"`
	Algorithm string `json:"algorithm"`
	Tag       uint16 `json:"tag"`
	Signs     bool   `json:"signs"` // or is only published
	// DS belongs into the zone above, if the key has a role there.
	DS string `json:"ds,omitempty"`
}

var (
	validServer = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,9}[a-z0-9])?$`)
	validZone   = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_/-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_/-]{0,61}[a-z0-9_])?)*$`)
)

// ServerName checks the name of a server. With a prefix it is that of an interface.
func ServerName(s string) (string, error) {
	if !validServer.MatchString(s) {
		return "", fmt.Errorf("%q is not a valid name: up to 11 lower case letters, digits and -, with a letter first", s)
	}
	return s, nil
}

// ZoneName returns the usual spelling of the name of a zone.
func ZoneName(s string) (string, error) {
	n := strings.ToLower(strings.TrimSuffix(s, "."))
	if len(n) > maxName || !validZone.MatchString(n) {
		return "", fmt.Errorf("%q is not the name of a zone, such as example.net or 2.0.192.in-addr.arpa", s)
	}
	return n, nil
}

// Device returns the name of the interface for the service addresses of a server.
func Device(server string) string { return DevicePrefix + server }

// DevicePrefix begins the names of interfaces that belong to this package.
const DevicePrefix = "dns-"

// File is the path of a zone in a backup. It has no extension, because the longest names
// leave no room for one.
func (z Stored) File() string { return "dns/" + z.Server + "/" + fileName(z.Zone) }

// fileName is for names of zones, which may have a slash (RFC 2317) but no plus.
func fileName(zone string) string { return strings.ReplaceAll(zone, "/", "+") }

func zoneOf(file string) string { return strings.ReplaceAll(file, "+", "/") }
